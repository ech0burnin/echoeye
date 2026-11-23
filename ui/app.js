// echoeye web ui — M6 stage b: the live dashboard.
// Polls /api/ui/state + /api/ui/events every 5s and renders three
// tabs: nodes (+ edges), checks (probe matrix), events. No build step,
// no external libraries, no raw HTML injection — all DOM is built
// through createElement/textContent, so untrusted strings (check
// reasons, event details) can never inject markup (CSP: default-src
// 'self').
(function () {
  "use strict";

  var POLL_MS = 5000;
  // A node counts as alive when gossip saw it recently. Generous on
  // purpose: the default gossip interval is 10s, one lost round must
  // not flip the dot. Stage d may refine (backoff-aware).
  var ALIVE_AFTER_MS = 90000;

  var state = null; // last /api/ui/state payload
  var events = [];  // last /api/ui/events payload (newest first)

  // ---------- tiny dom helpers ----------

  function $(id) { return document.getElementById(id); }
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

  // ---------- renderers ----------

  function renderHeader() {
    if (!state) return;
    var parts = ["нода #" + state.from, "rev " + state.revision];
    if (state.parent !== null && state.parent !== undefined) {
      parts.push("parent: " + nodeName(state.nodes || [], state.parent));
    }
    $("node").textContent = parts.join(" · ");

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
    $("channel").textContent = line;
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
    if (!nodes.length) { emptyRow(tbody, "нод нет", 4); return; }
    for (var j = 0; j < nodes.length; j++) {
      var n = nodes[j];
      var seenAt = lastSeen[n.id] || null;
      var age = seenAt !== null ? (state.now_ms - seenAt) : null;
      var alive = age !== null && age < ALIVE_AFTER_MS;
      var nameCell = td(n.name + " (#" + n.id + ")" + (n.id === state.from ? " · это мы" : ""));
      var dot = document.createElement("span");
      dot.className = "dot " + (alive ? "ok" : "dead");
      dot.title = alive ? "живой" : "нет свежих доказательств";
      nameCell.insertBefore(dot, nameCell.firstChild);
      tbody.appendChild(tr([
        nameCell,
        td(n.address),
        td(fmtAge(age)),
        td(alive ? "живой" : "тихая", alive ? "ok" : "fail")
      ]));
    }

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
    var checks = Object.keys(checkIds).sort();
    var nodes = Object.keys(nodeIds).map(Number).sort(function (a, b) { return a - b; });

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
    if (!checks.length) { emptyRow(tbody, "нет данных чеков", 1 + Math.max(1, nodes.length)); return; }
    for (var c = 0; c < checks.length; c++) {
      var cells = [td(checks[c])];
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
  }

  function renderEvents() {
    var tbody = $("events-body");
    clearEl(tbody);
    if (!events.length) { emptyRow(tbody, "событий нет", 4); return; }
    for (var i = 0; i < events.length; i++) {
      var ev = events[i];
      var down = ev.change === "down";
      tbody.appendChild(tr([
        td(fmtTime(ev.at_ms)),
        td(ev.target),
        td(down ? "down" : "recovered", down ? "fail" : "ok"),
        td(ev.detail)
      ]));
    }
  }

  // ---------- poll loop ----------

  function fetchJson(url) {
    return fetch(url, { credentials: "same-origin" }).then(function (r) {
      if (!r.ok) throw new Error("HTTP " + r.status + " " + url);
      return r.json();
    });
  }

  function poll() {
    var t = new Date();
    Promise.all([fetchJson("/api/ui/state"), fetchJson("/api/ui/events")])
      .then(function (rs) {
        state = rs[0];
        events = rs[1].events || [];
        renderHeader();
        renderNodes();
        renderChecks();
        renderCheckList();
        renderEvents();
        $("updated").textContent = "обновлено " + t.toLocaleTimeString();
      })
      .catch(function (e) {
        $("updated").textContent = "ошибка обновления: " + e.message;
      });
  }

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
          $("check-msg").textContent = "удаляю " + name + "…";
          sendJson("/api/ui/checks?name=" + encodeURIComponent(name), "DELETE", null)
            .then(function () { $("check-msg").textContent = "чек " + name + " удалён"; poll(); })
            .catch(function (e) { $("check-msg").textContent = "ошибка: " + e.message; });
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
      $("check-msg").textContent = "сохраняю чек " + spec.name + "…";
      sendJson("/api/ui/checks", "PUT", spec)
        .then(function () {
          $("check-msg").textContent = "чек " + spec.name + " сохранён, движок перезапущен";
          form.reset();
          poll();
        })
        .catch(function (e) { $("check-msg").textContent = "ошибка: " + e.message; });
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
      $("channel-msg").textContent = "устанавливаю канал…";
      sendJson("/api/ui/channel", "POST", channel)
        .then(function () {
          $("channel-msg").textContent = "канал установлен";
          form.reset();
          poll();
        })
        .catch(function (e) { $("channel-msg").textContent = "ошибка: " + e.message; });
    });

    var del = $("channel-del");
    if (!del) return;
    del.addEventListener("click", function () {
      $("channel-msg").textContent = "удаляю канал…";
      sendJson("/api/ui/channel", "DELETE", null)
        .then(function () { $("channel-msg").textContent = "канал удалён"; poll(); })
        .catch(function (e) { $("channel-msg").textContent = "ошибка: " + e.message; });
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
  wireCheckForm();
  wireChannelForm();
  poll();
  window.setInterval(poll, POLL_MS);
})();
