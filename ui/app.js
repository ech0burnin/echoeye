// echoeye web ui — M6: the live dashboard.
// Polls /api/ui/state + /api/ui/events and renders three tabs: nodes
// (+ edges), checks (probe matrix), events. No build step, no external
// libraries, no raw HTML injection — all DOM is built through
// createElement/textContent, so untrusted strings (check reasons,
// event details) can never inject markup (CSP: default-src 'self').
//
// Stage d: the poll loop is a self-rescheduling setTimeout chain — a
// hidden tab pauses it entirely (visibilitychange), a failing network
// doubles the delay (backoff, capped), a success resets it. Tables
// have status filters, the header has a logout form and a "last
// updated" badge that turns red on errors.
(function () {
  "use strict";

  var POLL_MS = 5000;
  var POLL_MAX_MS = 60000;
  var pollDelayMs = POLL_MS;
  var pollTimer = null;
  var pollInFlight = false;
  var sessionLost = false; // a redirected poll = cookie gone, stop polling

  // Status filters (M6-d): current choice per table, applied on
  // every render (from cached data — switching never refetches).
  var nodesFilter = "all";   // all | alive | quiet
  var checksFilter = "all";  // all | fail | ok
  var eventsFilter = "all";  // all | down | recovered

  // A node counts as alive when gossip saw it recently. Generous on
  // purpose: the default gossip interval is 10s, one lost round must
  // not flip the dot.
  var ALIVE_AFTER_MS = 90000;

  // The channel proxy's 502 text carries this marker when its own
  // process's mesh API does not answer; the hint names the likely cause.
  var MESH_UNREACHABLE_MARK = "mesh API unreachable";
  var MESH_UNREACHABLE_HINT = " — меш-API этой ноды не отвечает: демон слушает порт из net.listen_port?";

  var state = null; // last /api/ui/state payload
  var events = [];  // last /api/ui/events payload (newest first)

  // ---------- tiny dom helpers ----------

  function $(id) { return document.getElementById(id); }
  function setText(id, text) {
    var el = $(id);
    if (el) el.textContent = text;
  }
  function clearEl(el) { while (el.firstChild) el.removeChild(el.firstChild); }
  function td(text, cls) {
    var t = document.createElement("td");
    t.textContent = text === null || text === undefined ? "—" : String(text);
    if (cls) t.className = cls;
    return t;
  }
  function th(text) {
    var h = document.createElement("th");
    h.textContent = text;
    return h;
  }
  function tr(cells) {
    var r = document.createElement("tr");
    for (var i = 0; i < cells.length; i++) r.appendChild(cells[i]);
    return r;
  }
  function emptyRow(tbody, text, cols) {
    var r = document.createElement("tr");
    var c = td(text, "muted");
    c.colSpan = cols;
    r.appendChild(c);
    tbody.appendChild(r);
  }

  // ---------- formatting ----------

  function fmtAge(ms) {
    if (ms === null || ms === undefined) return null;
    var s = Math.max(0, Math.round(ms / 1000));
    if (s < 60) return s + " с";
    var m = Math.floor(s / 60);
    if (m < 60) return m + " мин";
    var h = Math.floor(m / 60);
    return h + " ч " + (m % 60) + " мин";
  }
  function fmtTime(ms) {
    var d = new Date(ms);
    return d.toLocaleString ? d.toLocaleString() : String(ms);
  }
  function nodeName(nodes, id) {
    for (var i = 0; i < nodes.length; i++) {
      if (nodes[i].id === id) return nodes[i].name + " (#" + id + ")";
    }
    return "#" + id;
  }
  // Human-facing error text: the server's explanation verbatim (the
  // proxy relays the wire 409 text), plus the 502 hint when it applies.
  function errMsg(e) {
    var msg = e && e.message ? e.message : String(e);
    if (msg.indexOf(MESH_UNREACHABLE_MARK) !== -1) msg += MESH_UNREACHABLE_HINT;
    return msg;
  }

  // ---------- tabs ----------

  var TABS = ["nodes", "checks", "events"];
  function showTab(name) {
    for (var i = 0; i < TABS.length; i++) {
      var t = TABS[i];
      var btn = $("tab-" + t);
      var sec = $("sec-" + t);
      if (!btn || !sec) continue;
      var active = t === name;
      btn.className = active ? "active" : "";
      sec.className = active ? "" : "hidden";
    }
  }

  // ---------- filters ----------

  var FILTER_ATTRS = ["data-nodes-filter", "data-checks-filter", "data-events-filter"];

  function setFilter(attr, value) {
    var btns = document.querySelectorAll("[" + attr + "]");
    for (var i = 0; i < btns.length; i++) {
      btns[i].className = btns[i].getAttribute(attr) === value ? "active" : "";
    }
    if (attr === "data-nodes-filter") nodesFilter = value;
    else if (attr === "data-checks-filter") checksFilter = value;
    else eventsFilter = value;
    renderAll();
  }
  function wireFilters() {
    for (var a = 0; a < FILTER_ATTRS.length; a++) {
      var btns = document.querySelectorAll("[" + FILTER_ATTRS[a] + "]");
      for (var i = 0; i < btns.length; i++) {
        (function (btn, attr) {
          btn.addEventListener("click", function () { setFilter(attr, btn.getAttribute(attr)); });
        })(btns[i], FILTER_ATTRS[a]);
      }
    }
  }
  // "показано X из Y" caption under a filtered table (hidden on "all")
  function countCaption(id, shown, total, filtered) {
    var el = $(id);
    if (!el) return;
    el.textContent = filtered ? "показано " + shown + " из " + total : "";
  }

  // ---------- renderers ----------

  function renderHeader() {
    if (!state) return;
    var parts = ["нода #" + state.from, "rev " + state.revision];
    if (state.parent !== null && state.parent !== undefined) {
      parts.push("parent: " + nodeName(state.nodes || [], state.parent));
    }
    setText("node", parts.join(" · "));

    var ch = state.channels;
    var line = "канал: ";
    if (!ch) {
      line += "нет данных";
    } else if (!ch.channel) {
      line += "выключен (version " + ch.version + ")";
    } else {
      line += ch.channel.kind + " " + ch.channel.url +
        " topic " + ch.channel.topic + " (version " + ch.version + ")";
    }
    setText("channel", line);
  }

  // ---------- release (stage 8c-3) ----------
  // `state.release` is the daemon's own release report (the same one
  // /api/release/status serves): nothing is derived here.

  function releaseRow(id) {
    var rel = state && state.release;
    var rows = (rel && rel.nodes) || [];
    for (var i = 0; i < rows.length; i++) {
      if (rows[i].id === id) return rows[i];
    }
    return null;
  }

  function renderRelease() {
    if (!state) return;
    var rel = state.release || null;
    var own = rel && rel.own ? rel.own : null;
    if (!own) {
      setText("release-own", "релиз: нет данных — update-луп ещё ничего не опубликовал");
    } else {
      var parts = [
        "релиз: running " + own.running,
        "latest " + (own.latest || "—"),
        "состояние " + own.state,
        "режим " + own.mode + " · волна " + own.wave
      ];
      if (own.attempt) parts.push("попытка " + own.attempt.version + ": " + own.attempt.outcome);
      if (own.wait_reason) parts.push("ждёт: " + own.wait_reason);
      setText("release-own", parts.join(" · "));
    }
    setText("release-totals",
      "latest " + ((rel && rel.latest) || "—") +
      " · отстали " + (rel ? rel.behind_count : 0) +
      " · провалов " + (rel ? rel.failed_count : 0));
  }

  // «Версия» cell of one node row: failed is red with the reason, a node
  // behind latest is highlighted, a legacy binary needs a manual switch;
  // a node the report has no row for shows «—».
  function versionCell(n) {
    var rr = releaseRow(n.id);
    if (!rr) return td(null);
    var cell;
    if (rr.failed) {
      var why = rr.attempt ? rr.attempt.version + ": " + rr.attempt.outcome : "нет данных о попытке";
      cell = td(rr.version + " · провал: " + why, "fail");
    } else if (rr.behind) {
      cell = td(rr.version + " · отстала" + (rr.legacy ? " · нужен ручной переход" : ""), "behind");
    } else if (rr.legacy) {
      cell = td(rr.version + " · нужен ручной переход", "unknown");
    } else {
      cell = td(rr.version);
    }
    if (rr.wait_reason && !rr.failed) {
      cell.textContent += " · ждёт";
      cell.title = rr.wait_reason;
    }
    return cell;
  }

  function renderNodes() {
    if (!state) return;
    var nodes = (state.nodes || []).slice().sort(function (a, b) { return a.id - b.id; });
    var lastSeen = {};
    var seen = state.seen || [];
    for (var i = 0; i < seen.length; i++) {
      var s = seen[i];
      if (!lastSeen[s.id] || s.at_ms > lastSeen[s.id]) lastSeen[s.id] = s.at_ms;
    }

    var tbody = $("nodes-body");
    clearEl(tbody);
    var shown = 0;
    for (var j = 0; j < nodes.length; j++) {
      var n = nodes[j];
      var seenAt = lastSeen[n.id] || null;
      var age = seenAt !== null ? (state.now_ms - seenAt) : null;
      var alive = age !== null && age < ALIVE_AFTER_MS;
      if (nodesFilter === "alive" && !alive) continue;
      if (nodesFilter === "quiet" && alive) continue;
      shown++;
      var nameCell = td(n.name + " (#" + n.id + ")" + (n.id === state.from ? " · это мы" : ""));
      var dot = document.createElement("span");
      dot.className = "dot " + (alive ? "ok" : "dead");
      dot.title = alive ? "живой" : "нет свежих доказательств";
      nameCell.insertBefore(dot, nameCell.firstChild);
      tbody.appendChild(tr([
        nameCell,
        versionCell(n),
        td(n.address),
        td(fmtAge(age)),
        td(alive ? "живой" : "тихая", alive ? "ok" : "fail")
      ]));
    }
    if (!shown) {
      emptyRow(tbody, nodes.length ? "под фильтр ничего не подходит" : "нод нет", 5);
    }
    countCaption("nodes-count", shown, nodes.length, nodesFilter !== "all");

    var etbody = $("edges-body");
    clearEl(etbody);
    var edges = state.edges || [];
    if (!edges.length) { emptyRow(etbody, "связей нет", 3); return; }
    for (var k = 0; k < edges.length; k++) {
      var e = edges[k];
      etbody.appendChild(tr([
        td(nodeName(nodes, e.a)),
        td(nodeName(nodes, e.b)),
        td(e.latency_ms === null || e.latency_ms === undefined ? "—" : e.latency_ms + " мс")
      ]));
    }
  }

  // Row class of one check across all nodes: 0 = some probe fails,
  // 1 = no failures but unknown cells, 2 = every cell ok. Drives the
  // fail-first sort order and the "с ошибками / без ошибок" filters.
  function checkRank(latest, checkId, nodes) {
    var rank = 2;
    for (var i = 0; i < nodes.length; i++) {
      var probe = latest[checkId + "\u0000" + nodes[i]];
      var status = probe && probe.outcome ? probe.outcome.status : null;
      if (status === "fail") return 0;
      if (status !== "ok") rank = 1;
    }
    return rank;
  }

  function renderChecks() {
    if (!state) return;
    // latest probe per (check_id, node_id); the table may contain
    // duplicates from racing gossip rounds — last write wins by ts.
    var latest = {};
    var probes = state.probes || [];
    for (var i = 0; i < probes.length; i++) {
      var p = probes[i];
      var key = p.check_id + "\u0000" + p.node_id;
      if (!latest[key] || p.measured_at >= latest[key].measured_at) latest[key] = p;
    }
    var checkIds = {}, nodeIds = {};
    for (var key2 in latest) {
      if (!Object.prototype.hasOwnProperty.call(latest, key2)) continue;
      var pr = latest[key2];
      checkIds[pr.check_id] = true;
      nodeIds[pr.node_id] = true;
    }
    var nodes = Object.keys(nodeIds).map(Number).sort(function (a, b) { return a - b; });
    var checks = Object.keys(checkIds).sort();
    var ranks = {};
    for (var r = 0; r < checks.length; r++) ranks[checks[r]] = checkRank(latest, checks[r], nodes);
    // failing checks first, then unknown-carrying, then clean; by name inside a class
    checks.sort(function (a, b) {
      return ranks[a] - ranks[b] || (a < b ? -1 : a > b ? 1 : 0);
    });

    var head = $("checks-head");
    clearEl(head);
    var hr = document.createElement("tr");
    hr.appendChild(th("чек"));
    for (var n = 0; n < nodes.length; n++) {
      hr.appendChild(th(nodeName(state.nodes || [], nodes[n])));
    }
    head.appendChild(hr);

    var tbody = $("checks-body");
    clearEl(tbody);
    var shown = 0;
    for (var c = 0; c < checks.length; c++) {
      var rank = ranks[checks[c]];
      if (checksFilter === "fail" && rank !== 0) continue;
      if (checksFilter === "ok" && rank === 0) continue;
      shown++;
      var cells = [td(checks[c], rank === 0 ? "fail" : rank === 1 ? "unknown" : "ok")];
      for (var m = 0; m < nodes.length; m++) {
        var probe = latest[checks[c] + "\u0000" + nodes[m]];
        if (!probe) {
          cells.push(td(null, "unknown"));
          continue;
        }
        var out = probe.outcome || {};
        if (out.status === "ok") {
          var cell = td(out.latency_ms + " мс", "ok");
          cell.title = fmtTime(probe.measured_at) + (probe.status ? " · HTTP " + probe.status : "");
          cells.push(cell);
        } else if (out.status === "fail") {
          var fc = td("fail", "fail");
          fc.title = out.reason || "";
          cells.push(fc);
        } else {
          var uc = td("unknown", "unknown");
          uc.title = out.reason || "";
          cells.push(uc);
        }
      }
      tbody.appendChild(tr(cells));
    }
    if (!shown) {
      emptyRow(tbody, checks.length ? "под фильтр ничего не подходит" : "нет данных чеков", 1 + Math.max(1, nodes.length));
    }
    countCaption("checks-count", shown, checks.length, checksFilter !== "all");
  }

  function renderEvents() {
    var tbody = $("events-body");
    clearEl(tbody);
    var shown = 0;
    for (var i = 0; i < events.length; i++) {
      var ev = events[i];
      var down = ev.change === "down";
      if (eventsFilter === "down" && !down) continue;
      if (eventsFilter === "recovered" && ev.change !== "recovered") continue;
      shown++;
      tbody.appendChild(tr([
        td(fmtTime(ev.at_ms)),
        td(ev.target),
        td(down ? "down" : "recovered", down ? "fail" : "ok"),
        td(ev.detail)
      ]));
    }
    if (!shown) {
      emptyRow(tbody, events.length ? "под фильтр ничего не подходит" : "событий нет", 4);
    }
    countCaption("events-count", shown, events.length, eventsFilter !== "all");
  }

  function renderAll() {
    renderHeader();
    renderRelease();
    renderNodes();
    renderChecks();
    renderCheckList();
    renderEvents();
  }

  // ---------- poll loop (M6-d) ----------
  //
  // poll() runs, then schedules itself with pollDelayMs: 5s normally,
  // doubled after every failure up to 60s, reset by any success. The
  // in-flight guard makes an overlapping call a no-op (the running one
  // will reschedule), a hidden tab cancels the pending timer outright
  // and the visibilitychange handler restarts the chain immediately.

  function schedule(delayMs) {
    if (pollTimer !== null) window.clearTimeout(pollTimer);
    pollTimer = window.setTimeout(poll, delayMs);
  }

  function fetchJson(url) {
    return fetch(url, { credentials: "same-origin" }).then(function (r) {
      // the cookie guard answers 303 /ui/login; a followed redirect with
      // an HTML body means the session is gone, not "broken json"
      if (r.redirected && r.url.indexOf("/ui/login") !== -1) {
        var gone = new Error("сессия закончилась — войдите заново");
        gone.sessionLost = true;
        throw gone;
      }
      if (!r.ok) throw new Error("HTTP " + r.status + " " + url);
      return r.json();
    });
  }

  function setBadge(text, fail) {
    var el = $("updated");
    if (!el) return;
    el.textContent = text;
    el.className = fail ? "fail" : "muted";
  }

  function poll() {
    pollTimer = null;
    if (pollInFlight || sessionLost) return;
    if (document.hidden) return; // paused; visibilitychange resumes the chain
    pollInFlight = true;
    var t = new Date();
    Promise.all([fetchJson("/api/ui/state"), fetchJson("/api/ui/events")])
      .then(function (rs) {
        pollDelayMs = POLL_MS;
        state = rs[0];
        events = rs[1].events || [];
        renderAll();
        setBadge("обновлено " + t.toLocaleTimeString(), false);
      })
      .catch(function (e) {
        if (e && e.sessionLost) {
          // stop polling, clear the dashboard, go to the login page
          sessionLost = true;
          state = null;
          events = [];
          renderAll();
          setBadge(e.message, true);
          window.location.assign("/ui/login");
          return;
        }
        pollDelayMs = Math.min(pollDelayMs * 2, POLL_MAX_MS);
        setBadge("ошибка обновления: " + errMsg(e) +
          " · повтор через " + Math.round(pollDelayMs / 1000) + " с", true);
      })
      .then(function () {
        pollInFlight = false;
        schedule(pollDelayMs);
      });
  }

  document.addEventListener("visibilitychange", function () {
    if (document.hidden) {
      if (pollTimer !== null) {
        window.clearTimeout(pollTimer);
        pollTimer = null;
      }
    } else {
      schedule(0); // back on screen: refresh right away
    }
  });

  // ---------- stage c: CRUD (checks + channel) ----------

  // Send a mutation and surface the server's explanation on failure
  // (the channel proxy passes the wire 409 text through verbatim).
  // All DOM feedback goes through textContent — no raw HTML paths.
  function sendJson(url, method, body) {
    var opts = { method: method, credentials: "same-origin" };
    if (body !== null && body !== undefined) {
      opts.headers = { "Content-Type": "application/json" };
      opts.body = JSON.stringify(body);
    }
    return fetch(url, opts).then(function (r) {
      if (r.redirected && r.url.indexOf("/ui/login") !== -1) {
        throw new Error("сессия закончилась — войдите заново");
      }
      return r.text().then(function (text) {
        if (!r.ok) throw new Error(text || ("HTTP " + r.status));
        return text;
      });
    });
  }

  function formValue(form, name) {
    var v = form.elements[name].value.trim();
    return v === "" ? null : v;
  }

  function renderCheckList() {
    var box = $("check-list");
    if (!box || !state) return;
    clearEl(box);
    var checks = state.checks || [];
    if (!checks.length) {
      var p = document.createElement("p");
      p.className = "muted";
      p.textContent = "чеков на этой ноде нет";
      box.appendChild(p);
      return;
    }
    var list = document.createElement("ul");
    list.className = "checks";
    for (var i = 0; i < checks.length; i++) {
      var item = document.createElement("li");
      var b = document.createElement("button");
      b.type = "button";
      b.className = "del";
      b.textContent = "×";
      b.title = "удалить чек " + checks[i].name;
      (function (name) {
        b.addEventListener("click", function () {
          setText("check-msg", "удаляю " + name + "…");
          sendJson("/api/ui/checks?name=" + encodeURIComponent(name), "DELETE", null)
            .then(function () { setText("check-msg", "чек " + name + " удалён"); schedule(0); })
            .catch(function (e) { setText("check-msg", "ошибка: " + errMsg(e)); });
        });
      })(checks[i].name);
      item.appendChild(b);
      var label = document.createElement("span");
      label.textContent = " " + checks[i].name + " · " + checks[i].url +
        " · каждые " + (checks[i].interval || 60) + "с · ждать " +
        (checks[i].expect || 200) + " · таймаут " + (checks[i].timeout || 3) + "с";
      item.appendChild(label);
      list.appendChild(item);
    }
    box.appendChild(list);
  }

  function wireCheckForm() {
    var form = $("check-add");
    if (!form) return;
    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      var spec = {
        name: formValue(form, "name"),
        url: formValue(form, "url"),
      };
      var expect = formValue(form, "expect");
      var interval = formValue(form, "interval");
      var timeout = formValue(form, "timeout");
      if (expect !== null) spec.expect = Number(expect);
      if (interval !== null) spec.interval = Number(interval);
      if (timeout !== null) spec.timeout = Number(timeout);
      setText("check-msg", "сохраняю чек " + spec.name + "…");
      sendJson("/api/ui/checks", "PUT", spec)
        .then(function () {
          setText("check-msg", "чек " + spec.name + " сохранён, движок перезапущен");
          form.reset();
          schedule(0);
        })
        .catch(function (e) { setText("check-msg", "ошибка: " + errMsg(e)); });
    });
  }

  function wireChannelForm() {
    var form = $("channel-set");
    if (!form) return;
    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      var channel = {
        kind: "ntfy",
        url: formValue(form, "url"),
        topic: formValue(form, "topic"),
      };
      var pd = formValue(form, "priority_down");
      var pr = formValue(form, "priority_recovered");
      if (pd !== null) channel.priority_down = Number(pd);
      if (pr !== null) channel.priority_recovered = Number(pr);
      setText("channel-msg", "устанавливаю канал…");
      sendJson("/api/ui/channel", "POST", channel)
        .then(function () {
          setText("channel-msg", "канал установлен");
          form.reset();
          schedule(0);
        })
        .catch(function (e) { setText("channel-msg", "ошибка: " + errMsg(e)); });
    });

    var del = $("channel-del");
    if (!del) return;
    del.addEventListener("click", function () {
      setText("channel-msg", "удаляю канал…");
      sendJson("/api/ui/channel", "DELETE", null)
        .then(function () { setText("channel-msg", "канал удалён"); schedule(0); })
        .catch(function (e) { setText("channel-msg", "ошибка: " + errMsg(e)); });
    });
  }

  // ---------- wiring ----------

  var buttons = document.querySelectorAll("[data-tab]");
  for (var b = 0; b < buttons.length; b++) {
    (function (btn) {
      btn.addEventListener("click", function () { showTab(btn.getAttribute("data-tab")); });
    })(buttons[b]);
  }
  showTab("nodes");
  wireFilters();
  wireCheckForm();
  wireChannelForm();
  poll(); // the chain reschedules itself — no fixed-interval timer
})();
