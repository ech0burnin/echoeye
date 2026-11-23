//! M6 web UI: cookie-session auth over the shared network secret plus
//! embedded static assets (`ui/*` via `include_str!` — the daemon stays
//! one static binary with zero target-host dependencies).
//!
//! Auth model (PLAN M6-a / Sonar recon §4): `POST /ui/login {secret}`
//! compares against `cfg.auth.network_secret` in constant time and on
//! success plants an HttpOnly + SameSite=Strict cookie (8h Max-Age).
//! The cookie value is `HMAC(network_secret, salt)` with a random
//! per-START salt, so a session never survives a daemon restart. The
//! existing `X-Em-Token` middleware (the nodes' wire protocol) is
//! deliberately untouched — this module runs its own `/ui` cookie guard.
//!
//! Mounting: `transport::router` merges [`router`] (the UI is reachable
//! on the mesh port too, where the `/` compass redirects browsers to
//! the parent), while [`serve`] binds the dedicated `[webui]` listener
//! (default `127.0.0.1:8686`) with a bare-`/` → `/ui/` redirect.

use crate::channels::{mask_topic, ChannelState, DeliveryChannel};
use crate::checks::{chrono_pseudo::Ts, HttpCheckSpec, SiteProbe};
use crate::config::EdgeEntry;
use crate::crypto;
use crate::docker::DockerProbe;
use crate::selfstats::UnitStatus;
use crate::sshmatrix::SshProbe;
use crate::transport::{NodeState, SeenEntry};
use axum::{
    body::Bytes,
    extract::{Query, Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Redirect, Response},
    routing::{get, put},
    Json, Router,
};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::Sha256;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

type HmacSha256 = Hmac<Sha256>;

const SESSION_COOKIE: &str = "em_session";
const SESSION_MAX_AGE_SECS: u64 = 8 * 3600;
/// Domain separation for the session HMAC (never collides with the
/// inter-node token scheme, which hashes period indices).
const SESSION_MAC_PREFIX: &[u8] = b"em-webui-session-v1:";
/// Consecutive failed logins answered instantly before the delay ladder
/// kicks in (the 4th failure is the first delayed one).
const LOGIN_FREE_FAILS: u32 = 3;
const LOGIN_DELAY_STEP_MS: u64 = 250;
const LOGIN_DELAY_CAP_MS: u64 = 4000;
/// Failure-counter decay: after a quiet minute the ladder resets, so a
/// fat-fingered operator (or a passing scanner) cannot lock the login
/// out for good.
const LOGIN_WINDOW: Duration = Duration::from_secs(60);

/// Everything the UI serves is same-origin (`default-src 'self'`); no
/// inline scripts/styles — the assets live in `ui/app.js`/`ui/style.css`.
const CSP: &str = "default-src 'self'";

/// Dashboard read API (M6-b): tail size for `GET /api/ui/events`,
/// overridable via `?limit=`, clamped to this ceiling.
const EVENTS_DEFAULT_LIMIT: usize = 200;
const EVENTS_MAX_LIMIT: usize = 1000;
/// Where the daemon keeps the event history relative to network.toml
/// (see `cli::run`: persist = `<dir>/network.toml`, events log =
/// `<dir>/logs/events.jsonl`).
const EVENTS_REL_PATH: [&str; 2] = ["logs", "events.jsonl"];

const INDEX_HTML: &str = include_str!("../ui/index.html");
const APP_JS: &str = include_str!("../ui/app.js");
const STYLE_CSS: &str = include_str!("../ui/style.css");

/// Standalone sign-in page: a plain HTML form (no JS needed, CSP-clean).
/// A form post answers 303 → `/ui/` with the session cookie; API-style
/// JSON posts get a JSON reply — see [`login_submit`].
const LOGIN_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>echoeye &middot; sign in</title>
<link rel="stylesheet" href="/ui/style.css">
</head>
<body class="login">
<main>
  <h1>echoeye</h1>
  <p class="muted">network secret required</p>
  <form method="post" action="/ui/login">
    <input type="password" name="secret" placeholder="network secret" autofocus required>
    <button type="submit">sign in</button>
  </form>
</main>
</body>
</html>
"#;

// ---------- session tokens ----------

/// Session cookie value: HMAC(secret, per-start salt), first 16 bytes hex.
fn session_token(secret: &str, salt: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(SESSION_MAC_PREFIX);
    mac.update(salt.as_bytes());
    let out = mac.finalize().into_bytes();
    hex::encode(&out[..16])
}

/// Verify a presented cookie value in constant time. `verify_slice`
/// (the MAC trait's CT compare) insists on a FULL-length tag, so with
/// our truncated 16-byte tokens the honest equivalent is a
/// `constant_time_eq` on the hex renderings — hex maps 4 bits per
/// char, no secret-dependent branching.
fn verify_session(secret: &str, salt: &str, presented: &str) -> bool {
    let expected = session_token(secret, salt);
    crypto::constant_time_eq(expected.as_bytes(), presented.as_bytes())
}

// ---------- webui state ----------

/// Per-start web UI state: the owning node (secret lives in its config),
/// the random session salt, the login rate-limit ladder and the M6-c
/// CRUD plumbing: a short-timeout HTTP client plus the loopback address
/// of THIS process's mesh API (the channel proxy posts to the real
/// wire route, see [`proxy_wire`]).
pub struct WebUi {
    pub node: Arc<NodeState>,
    salt: String,
    gate: Mutex<LoginGate>,
    /// Loopback `host:port` of this process's mesh listener
    /// (`net.listen_port` by default; tests inject their ephemeral
    /// router via [`router_with_wire`]).
    wire_addr: String,
    http: reqwest::Client,
}

#[derive(Default)]
struct LoginGate {
    fails: u32,
    last_fail: Option<Instant>,
}

impl LoginGate {
    fn expired(&self) -> bool {
        self.last_fail
            .map(|t| t.elapsed() >= LOGIN_WINDOW)
            .unwrap_or(false)
    }

    fn reset(&mut self) {
        self.fails = 0;
        self.last_fail = None;
    }
}

impl WebUi {
    pub fn new(node: Arc<NodeState>) -> Self {
        let wire_addr = format!("127.0.0.1:{}", node.cfg.read().unwrap().net.listen_port);
        Self::with_wire(node, wire_addr)
    }

    fn with_wire(node: Arc<NodeState>, wire_addr: String) -> Self {
        Self {
            node,
            salt: crypto::random_hex(16),
            gate: Mutex::new(LoginGate::default()),
            wire_addr,
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(5))
                .build()
                .expect("reqwest client"),
        }
    }

    /// The live network secret (read per request, same as the token
    /// middleware — an operator editing network.toml + SIGHUP-style
    /// restart is the only real rotation path today).
    fn secret(&self) -> String {
        self.node.cfg.read().unwrap().auth.network_secret.clone()
    }

    fn session_ok(&self, presented: &str) -> bool {
        verify_session(&self.secret(), &self.salt, presented)
    }

    fn login_succeeded(&self) {
        self.gate.lock().unwrap().reset();
    }

    /// Record a failed login; returns how long to stall before answering.
    fn login_failed(&self) -> Duration {
        let mut g = self.gate.lock().unwrap();
        if g.expired() {
            g.reset();
        }
        g.fails += 1;
        g.last_fail = Some(Instant::now());
        fail_delay(g.fails)
    }
}

/// Stall time after the Nth CONSECUTIVE failure: the first
/// [`LOGIN_FREE_FAILS`] are free, then a linear ladder capped at
/// [`LOGIN_DELAY_CAP_MS`]. Pure so tests can pin the ladder exactly.
fn fail_delay(fails: u32) -> Duration {
    if fails <= LOGIN_FREE_FAILS {
        Duration::ZERO
    } else {
        let steps = u64::from(fails - LOGIN_FREE_FAILS);
        Duration::from_millis((steps * LOGIN_DELAY_STEP_MS).min(LOGIN_DELAY_CAP_MS))
    }
}

// ---------- handlers ----------

fn page(body: &'static str, ctype: &'static str) -> Response {
    (
        [(header::CONTENT_TYPE, ctype), (header::CACHE_CONTROL, "no-store")],
        body,
    )
        .into_response()
}

async fn login_page() -> Response {
    page(LOGIN_HTML, "text/html; charset=utf-8")
}

async fn index_page() -> Response {
    page(INDEX_HTML, "text/html; charset=utf-8")
}

async fn app_js() -> Response {
    page(APP_JS, "application/javascript; charset=utf-8")
}

async fn style_css() -> Response {
    page(STYLE_CSS, "text/css; charset=utf-8")
}

/// `POST /ui/login` — body is either JSON `{"secret": "..."}` (API/fetch
/// style, replied to with JSON) or a form field `secret=...` (the plain
/// HTML login form, replied to with 303 → `/ui/`). Both compare against
/// the network secret in constant time and set the session cookie on
/// success; failures count into the delay ladder.
async fn login_submit(State(web): State<Arc<WebUi>>, headers: HeaderMap, body: Bytes) -> Response {
    let given = match parse_secret(&headers, &body) {
        Some(s) => s,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                r#"expected {"secret": "..."} JSON or a secret= form field"#,
            )
                .into_response()
        }
    };
    let want = web.secret();
    if crypto::constant_time_eq(given.as_bytes(), want.as_bytes()) {
        web.login_succeeded();
        let token = session_token(&want, &web.salt);
        let cookie = format!(
            "{SESSION_COOKIE}={token}; Path=/; Max-Age={SESSION_MAX_AGE_SECS}; HttpOnly; SameSite=Strict"
        );
        let wants_json = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|ct| ct.contains("json"))
            .unwrap_or(false);
        let mut resp = if wants_json {
            Json(json!({ "ok": true })).into_response()
        } else {
            Redirect::to("/ui/").into_response()
        };
        if let Ok(v) = cookie.parse() {
            resp.headers_mut().insert(header::SET_COOKIE, v);
        }
        resp
    } else {
        let delay = web.login_failed();
        tracing::warn!(delay_ms = delay.as_millis() as u64, "webui login failed");
        tokio::time::sleep(delay).await;
        (StatusCode::UNAUTHORIZED, "wrong secret").into_response()
    }
}

fn parse_secret(headers: &HeaderMap, body: &[u8]) -> Option<String> {
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.contains("json"))
        .unwrap_or(false);
    if is_json {
        let v: serde_json::Value = serde_json::from_slice(body).ok()?;
        v.get("secret")?.as_str().map(str::to_string)
    } else {
        let form = std::str::from_utf8(body).ok()?;
        form_field(form, "secret")
    }
}

/// Extract `name` from an `application/x-www-form-urlencoded` body.
fn form_field(form: &str, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    form.split('&').find_map(|pair| pair.strip_prefix(&prefix).map(percent_decode))
}

/// Minimal percent-decoding for form values (`+` = space, `%XX` hex).
/// Broken escapes pass through verbatim — a login secret either decodes
/// or simply doesn't match, there is nothing to attack here.
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let decoded = std::str::from_utf8(&bytes[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                match decoded {
                    Some(b) => {
                        out.push(b);
                        i += 3;
                    }
                    None => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------- stage b: dashboard read API ----------

/// Node projection for the dashboard: id/name/address only. The gossip
/// `NodeEntry` also carries `public_key` and the `ssh` dial params —
/// key material and jump-host credentials the browser has no business
/// seeing (PLAN M6-b: state WITHOUT public_key/ssh).
#[derive(Serialize)]
struct UiNode {
    id: u32,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    address: Option<String>,
}

/// Channel projection with the topic masked by the daemon's own 3-char
/// rule ([`mask_topic`]) — the ntfy topic doubles as a push credential
/// and must never reach the browser in clear (same rule as every log
/// line, PLAN M6-b).
#[derive(Serialize)]
struct UiChannel {
    kind: &'static str,
    url: String,
    topic: String,
    priority_down: u8,
    priority_recovered: u8,
}

#[derive(Serialize)]
struct UiChannels {
    version: u64,
    /// None at version > 0 = explicitly cleared (not "unknown").
    #[serde(skip_serializing_if = "Option::is_none")]
    channel: Option<UiChannel>,
}

/// `GET /api/ui/state` payload: the gossip snapshot minus secrets plus
/// `now_ms` (server clock) so the UI can render `seen` ages without
/// trusting the browser's clock.
#[derive(Serialize)]
struct UiState {
    from: u32,
    revision: u64,
    now_ms: u64,
    parent: Option<u32>,
    nodes: Vec<UiNode>,
    edges: Vec<EdgeEntry>,
    probes: Vec<SiteProbe>,
    ssh: Vec<SshProbe>,
    seen: Vec<SeenEntry>,
    units: Vec<UnitStatus>,
    docker: Vec<DockerProbe>,
    /// M6-c: THIS node's local `[[checks]]` specs (checks are not
    /// gossip-replicated — read from the live config, not the snapshot)
    /// so the dashboard can render the CRUD forms and the "applies on
    /// this node" list.
    checks: Vec<HttpCheckSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    channels: Option<UiChannels>,
}

/// Mask the channel state for the browser (topic only; url/priorities
/// are operator settings, not credentials).
fn mask_channels(state: Option<ChannelState>) -> Option<UiChannels> {
    let st = state?;
    let channel = st.channel.as_ref().map(
        |DeliveryChannel::Ntfy { url, topic, priority_down, priority_recovered }| UiChannel {
            kind: "ntfy",
            url: url.clone(),
            topic: mask_topic(topic),
            priority_down: *priority_down,
            priority_recovered: *priority_recovered,
        },
    );
    Some(UiChannels { version: st.version, channel })
}

/// JSON reply with `Cache-Control: no-store` — dashboard data is live
/// state, a cached page is a stale dashboard (PLAN M6-d, one header,
/// applied from day one).
fn api_json(v: impl Serialize) -> Response {
    let mut resp = Json(v).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    resp
}

/// `GET /api/ui/state` — the live dashboard projection of the gossip
/// snapshot (fake-node smoke: a probe recorded by `record_own_probe`
/// surfaces here, see the stage-b tests).
async fn ui_state(State(web): State<Arc<WebUi>>) -> Response {
    let snap = web.node.snapshot_msg();
    api_json(UiState {
        from: snap.from,
        revision: snap.revision,
        now_ms: Ts::now().unix_ms(),
        parent: *web.node.parent.read().unwrap(),
        nodes: snap
            .nodes
            .into_iter()
            .map(|n| UiNode { id: n.id, name: n.name, address: n.address })
            .collect(),
        edges: snap.edges,
        probes: snap.probes,
        ssh: snap.ssh,
        seen: snap.seen,
        units: snap.units,
        docker: snap.docker,
        checks: web.node.cfg.read().unwrap().checks.clone(),
        channels: mask_channels(snap.channels),
    })
}

#[derive(Deserialize)]
struct EventsQuery {
    limit: Option<usize>,
}

/// The daemon's event history path, derived from `persist_path` the
/// same way `cli::run` derives it (network.toml lives in `<dir>`,
/// events in `<dir>/logs/events.jsonl`). No persist path (tests,
/// library embedding) = no history to serve.
fn events_log_path(node: &NodeState) -> Option<PathBuf> {
    let persist = node.persist_path.as_ref()?;
    let dir = persist.parent().unwrap_or(std::path::Path::new(""));
    Some(dir.join(EVENTS_REL_PATH[0]).join(EVENTS_REL_PATH[1]))
}

/// Last `limit` parseable events from the JSONL history plus the count
/// of dropped garbage lines. Tolerates a missing file (empty) and
/// stray non-JSON lines (skipped, counted) — the same contract as the
/// CLI's `status` tail, so a corrupted log never breaks the dashboard.
/// Pure so tests can pin the semantics without a server.
fn events_tail(path: &std::path::Path, limit: usize) -> (Vec<crate::events::Event>, usize) {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let mut events = Vec::new();
    let mut dropped = 0usize;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<crate::events::Event>(line) {
            Ok(ev) => events.push(ev),
            Err(_) => dropped += 1,
        }
    }
    if events.len() > limit {
        events.drain(..events.len() - limit);
    }
    (events, dropped)
}

/// `GET /api/ui/events?limit=N` — tail of THIS node's own confirmed
/// state transitions, newest first for direct top-down rendering.
async fn ui_events(
    State(web): State<Arc<WebUi>>,
    Query(q): Query<EventsQuery>,
) -> Response {
    let limit = q.limit.unwrap_or(EVENTS_DEFAULT_LIMIT).clamp(1, EVENTS_MAX_LIMIT);
    let (mut events, dropped) = match events_log_path(&web.node) {
        Some(path) => events_tail(&path, limit),
        None => (Vec::new(), 0),
    };
    events.reverse(); // newest first
    api_json(json!({ "events": events, "dropped": dropped }))
}

// ---------- stage c: CRUD (channels proxy + local checks) ----------

/// One proxied call to THIS process's mesh wire API (`/api/channel`).
///
/// The conductor's proxy pattern (M6-c risk 1): the browser
/// authenticates ONLY with the cookie session — no double auth. Inside,
/// the server mints a real `X-Em-Token` (`crypto::token_now`, the same
/// 30s-period HMAC the nodes use) plus `X-Em-Node` and calls the
/// loopback wire route, so the token and the network secret never
/// leave the process.
///
/// Replies pass through status-first: a non-2xx (the parent gate's 409
/// "must run on the parent node") keeps its status and explanation
/// text verbatim. A 2xx body is a `ChannelState` carrying the FULL
/// topic — that is re-serialized through [`mask_channels`] before it
/// reaches the browser: the full topic is never UI-visible, replacing
/// a channel means typing it again in full.
async fn proxy_wire(web: &WebUi, method: reqwest::Method, body: Option<serde_json::Value>) -> Response {
    let secret = web.secret();
    let self_id = web.node.cfg.read().unwrap().self_id;
    let url = format!("http://{}/api/channel", web.wire_addr);
    let mut req = web
        .http
        .request(method, &url)
        .header("X-Em-Token", crypto::token_now(&secret))
        .header("X-Em-Node", self_id.to_string());
    if let Some(v) = &body {
        req = req.json(v);
    }
    match req.send().await {
        Ok(resp) => {
            let status = resp.status();
            if status.is_success() {
                match resp.json::<ChannelState>().await {
                    Ok(st) => api_json(json!({
                        "ok": true,
                        "channels": mask_channels(Some(st)),
                    })),
                    Err(e) => (
                        StatusCode::BAD_GATEWAY,
                        format!("mesh API reply not understood: {e}"),
                    )
                        .into_response(),
                }
            } else {
                // the wire route's own status + text, verbatim (409
                // non-parent and friends)
                let text = resp.text().await.unwrap_or_default();
                let code =
                    StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
                (code, text).into_response()
            }
        }
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            format!("mesh API unreachable at {}: {e}", web.wire_addr),
        )
            .into_response(),
    }
}

/// `POST /api/ui/channel` (cookie session): install/replace the
/// mesh-wide delivery channel. Proxied to the parent-only wire route:
/// on the parent → 200 with the masked channel state at version+1; on
/// a non-parent → the wire 409 and its explanation text.
async fn ui_channel_set(
    State(web): State<Arc<WebUi>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    proxy_wire(&web, reqwest::Method::POST, Some(body)).await
}

/// `DELETE /api/ui/channel` (cookie session): alerts off for the whole
/// mesh — `channel: None` at version+1, proxied like the set.
async fn ui_channel_clear(State(web): State<Arc<WebUi>>) -> Response {
    proxy_wire(&web, reqwest::Method::DELETE, None).await
}

/// Reply payload of the check CRUD routes: the resulting local spec
/// list, so the UI can re-render its forms from one round trip.
fn checks_reply(node: &NodeState) -> Response {
    let checks = node.cfg.read().unwrap().checks.clone();
    api_json(json!({ "ok": true, "checks": checks }))
}

/// `PUT /api/ui/checks` (cookie session): upsert ONE check in the
/// LOCAL `[[checks]]` table of THIS node (a spec with the same name is
/// replaced). Checks are not gossip-replicated — `merge_into` adopts
/// only nodes+edges — so the edit is local BY DESIGN (PLAN M6-c,
/// mesh-CRUD is a separate milestone). The edit persists to
/// network.toml (`persist_path`, atomic tmp+rename) and the check
/// engine restarts on the new spec set right away
/// ([`crate::cli::restart_check_engine`]) — no daemon restart.
///
/// Deliberately NO revision bump: `checks` is runtime-observability
/// data, not admin content (same class as edge latencies and `units`,
/// see config.rs) — checks are not part of `admin_hash`, and a bump
/// would fork the admin hash against peers and could clobber a
/// concurrent node/edge edit in the revision race (`adopt` wins
/// wholesale). The edit is invisible to gossip, exactly as intended.
async fn ui_check_put(State(web): State<Arc<WebUi>>, Json(spec): Json<HttpCheckSpec>) -> Response {
    let name = spec.name.trim().to_string();
    let url_ok = spec.url.starts_with("http://") || spec.url.starts_with("https://");
    if name.is_empty() || !url_ok {
        return (
            StatusCode::BAD_REQUEST,
            "check needs a non-empty name and an http:// or https:// url",
        )
            .into_response();
    }
    let mut spec = spec;
    spec.name = name;
    {
        let mut g = web.node.cfg.write().unwrap();
        match g.checks.iter_mut().find(|c| c.name == spec.name) {
            Some(slot) => *slot = spec.clone(), // upsert: replace in place
            None => g.checks.push(spec.clone()),
        }
    }
    web.node.persist();
    crate::cli::restart_check_engine(&web.node);
    tracing::info!(check = %spec.name, "check upserted via webui (local [[checks]], engine restarted)");
    checks_reply(&web.node)
}

#[derive(Deserialize)]
struct CheckNameQuery {
    name: String,
}

/// `DELETE /api/ui/checks?name=X` (cookie session): remove one check
/// from the LOCAL `[[checks]]` table, persist, restart the engine on
/// the remaining specs and drop the check's rows from the shared
/// probe table so it disappears from the dashboard at once (a peer
/// still running the same check legitimately re-adds ITS row on the
/// next gossip round — the check still exists elsewhere).
async fn ui_check_delete(
    State(web): State<Arc<WebUi>>,
    Query(q): Query<CheckNameQuery>,
) -> Response {
    let name = q.name.trim().to_string();
    let removed = {
        let mut g = web.node.cfg.write().unwrap();
        let before = g.checks.len();
        g.checks.retain(|c| c.name != name);
        before != g.checks.len()
    };
    if !removed {
        return (StatusCode::NOT_FOUND, format!("check {name:?} is not configured")).into_response();
    }
    web.node.persist();
    crate::cli::restart_check_engine(&web.node);
    // tolerate one last in-flight probe from the signalled engine
    web.node.probes.write().unwrap().retain(|(cid, _), _| *cid != name);
    tracing::info!(check = %name, "check removed via webui (local [[checks]], engine restarted)");
    checks_reply(&web.node)
}

// ---------- middleware ----------

/// Cookie gate for `/ui` pages and assets: no valid `em_session` cookie
/// → 303 to the login page. The login route itself stays public.
async fn cookie_guard(State(web): State<Arc<WebUi>>, req: Request, next: Next) -> Response {
    let presented = req
        .headers()
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|cookies| {
            cookies
                .split(';')
                .map(str::trim)
                .find_map(|c| c.strip_prefix(&format!("{SESSION_COOKIE}=")))
        });
    let ok = presented.map(|token| web.session_ok(token)).unwrap_or(false);
    if ok {
        next.run(req).await
    } else {
        Redirect::to("/ui/login").into_response()
    }
}

/// CSP on every webui response (pages, assets, redirects alike) — one
/// header, enforced browser-side even though everything is same-origin.
async fn csp_middleware(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    resp.headers_mut()
        .insert(header::CONTENT_SECURITY_POLICY, header::HeaderValue::from_static(CSP));
    resp
}

// ---------- routers ----------

/// `/ui/*` routes (state = [`WebUi`]). Merged into `transport::router`
/// so the UI is reachable on the mesh port too — a browser sent there
/// by the `/` compass (parent redirect) finds the login page. The
/// channel proxy targets the loopback mesh listener derived from
/// `net.listen_port` (correct for the daemon); tests with ephemeral
/// routers use [`router_with_wire`] instead.
pub fn router(node: Arc<NodeState>) -> Router {
    let wire_addr = format!("127.0.0.1:{}", node.cfg.read().unwrap().net.listen_port);
    router_with_wire(node, wire_addr)
}

/// Same as [`router`], with an explicit wire-API address (the mesh
/// router's ephemeral bind in tests).
pub fn router_with_wire(node: Arc<NodeState>, wire_addr: String) -> Router {
    let web = Arc::new(WebUi::with_wire(node, wire_addr));
    let guarded = Router::new()
        .route("/ui", get(index_page))
        .route("/ui/", get(index_page))
        .route("/ui/app.js", get(app_js))
        .route("/ui/style.css", get(style_css))
        .route("/api/ui/state", get(ui_state))
        .route("/api/ui/events", get(ui_events))
        .route(
            "/api/ui/channel",
            axum::routing::post(ui_channel_set).delete(ui_channel_clear),
        )
        .route(
            "/api/ui/checks",
            put(ui_check_put).delete(ui_check_delete),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            web.clone(),
            cookie_guard,
        ));
    Router::new()
        .route("/ui/login", get(login_page).post(login_submit))
        .merge(guarded)
        .layer(axum::middleware::from_fn(csp_middleware))
        .with_state(web)
}

async fn root_to_ui() -> Redirect {
    Redirect::to("/ui/")
}

/// The standalone `[webui]` listener's router: the `/ui/*` routes plus a
/// bare-`/` redirect, so the criterion URL `http://127.0.0.1:8686/`
/// lands on the UI. The mesh API itself stays on the mesh port — the
/// UI's fetches (stage b: `/api/ui/*`) are same-origin here.
pub fn standalone_router(node: Arc<NodeState>) -> Router {
    Router::new()
        .route("/", get(root_to_ui))
        .merge(router(node))
}

/// Bind the dedicated web UI listener (`[webui] listen`, default
/// `127.0.0.1:8686`). Called from `cli::run` in a spawned task; a bind
/// failure (port busy) is reported by the caller, the daemon itself
/// keeps running — monitoring outranks the dashboard.
pub async fn serve(node: Arc<NodeState>, listen: &str) -> anyhow::Result<()> {
    let addr: SocketAddr = listen
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid [webui] listen {listen:?}: {e}"))?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "webui listening");
    axum::serve(listener, standalone_router(node)).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::NetworkConfig;
    use crate::transport::{router as mesh_router, NodeClient, NodeState};

    fn node() -> Arc<NodeState> {
        Arc::new(NodeState::new(NetworkConfig::bootstrap(
            "test-secret".into(),
            "n1".into(),
        )))
    }

    /// Live axum server on an ephemeral port, transport.rs:1249 pattern.
    async fn spawn(app: Router) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("http://127.0.0.1:{port}")
    }

    /// Redirects must NOT be followed — we assert on 303 + Location.
    fn client() -> reqwest::Client {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
    }

    // ---------- unit: session token ----------

    #[test]
    fn session_token_is_bound_to_secret_and_salt() {
        let a = session_token("s1", "salt-a");
        assert_eq!(a.len(), 32, "hex of the first 16 MAC bytes");
        assert_eq!(a, session_token("s1", "salt-a"), "deterministic");
        assert_ne!(a, session_token("s2", "salt-a"), "secret-bound");
        assert_ne!(a, session_token("s1", "salt-b"), "salt-bound (per start)");

        assert!(verify_session("s1", "salt-a", &a));
        assert!(!verify_session("s2", "salt-a", &a));
        assert!(!verify_session("s1", "salt-a", "deadbeefdeadbeefdeadbeefdeadbeef"));
        assert!(!verify_session("s1", "salt-a", ""));
        assert!(!verify_session("s1", "salt-a", "zz"), "non-hex rejected");
    }

    // ---------- unit: rate-limit ladder ----------

    #[test]
    fn fail_delay_ladder() {
        assert_eq!(fail_delay(0), Duration::ZERO);
        assert_eq!(fail_delay(LOGIN_FREE_FAILS), Duration::ZERO);
        assert_eq!(
            fail_delay(LOGIN_FREE_FAILS + 1),
            Duration::from_millis(LOGIN_DELAY_STEP_MS)
        );
        assert_eq!(
            fail_delay(LOGIN_FREE_FAILS + 2),
            Duration::from_millis(2 * LOGIN_DELAY_STEP_MS)
        );
        assert_eq!(
            fail_delay(10_000),
            Duration::from_millis(LOGIN_DELAY_CAP_MS),
            "capped"
        );
    }

    // ---------- unit: form parsing ----------

    #[test]
    fn form_fields_percent_decode() {
        assert_eq!(form_field("secret=abc&x=1", "secret").as_deref(), Some("abc"));
        assert_eq!(form_field("x=1&secret=a%20b%2Fc", "secret").as_deref(), Some("a b/c"));
        assert_eq!(form_field("secret=a+b", "secret").as_deref(), Some("a b"));
        // non-ASCII secrets survive the roundtrip
        assert_eq!(
            form_field("secret=%D1%82%D0%B5%D1%81%D1%82", "secret").as_deref(),
            Some("тест")
        );
        assert_eq!(form_field("secret=%zz", "secret").as_deref(), Some("%zz"));
        assert_eq!(form_field("a=1", "secret"), None);
    }

    // ---------- integration: login + gating ----------

    #[tokio::test]
    async fn login_json_ok_sets_cookie_and_grants_access() {
        let base = spawn(router(node())).await;
        let c = client();

        let r = c
            .post(format!("{base}/ui/login"))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(r#"{"secret":"test-secret"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        // headers first: r.json() consumes the response
        let set_cookie = r
            .headers()
            .get(reqwest::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert_eq!(r.json::<serde_json::Value>().await.unwrap()["ok"], json!(true));
        assert!(set_cookie.starts_with("em_session="), "cookie name: {set_cookie}");
        assert!(set_cookie.contains("HttpOnly"), "{set_cookie}");
        assert!(set_cookie.contains("SameSite=Strict"), "{set_cookie}");
        assert!(set_cookie.contains("Max-Age=28800"), "8h: {set_cookie}");

        // browsers echo only the name=value pair back
        let cookie = set_cookie.split(';').next().unwrap().to_string();

        // /ui/ WITH the cookie -> 200 html under CSP
        let r = c
            .get(format!("{base}/ui/"))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(
            r.headers().get(reqwest::header::CONTENT_SECURITY_POLICY).unwrap(),
            "default-src 'self'"
        );
        assert_eq!(r.headers().get(reqwest::header::CACHE_CONTROL).unwrap(), "no-store");
        assert!(r.text().await.unwrap().contains("echoeye"));

        // /ui/ WITHOUT the cookie -> 303 to the login page
        let r = c.get(format!("{base}/ui/")).send().await.unwrap();
        assert_eq!(r.status(), 303);
        assert_eq!(r.headers().get(reqwest::header::LOCATION).unwrap(), "/ui/login");
    }

    #[tokio::test]
    async fn login_form_post_redirects_with_cookie() {
        let base = spawn(router(node())).await;
        let c = client();

        let r = c
            .post(format!("{base}/ui/login"))
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body("secret=test-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 303, "form login redirects to /ui/");
        assert_eq!(r.headers().get(reqwest::header::LOCATION).unwrap(), "/ui/");
        assert!(r
            .headers()
            .get(reqwest::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("em_session="));
    }

    #[tokio::test]
    async fn login_wrong_secret_401_then_delayed() {
        let base = spawn(router(node())).await;
        let c = client();
        let wrong = json!({ "secret": "nope" });

        // the first LOGIN_FREE_FAILS failures answer without a stall
        let t0 = Instant::now();
        for _ in 0..LOGIN_FREE_FAILS {
            let r = c.post(format!("{base}/ui/login")).json(&wrong).send().await.unwrap();
            assert_eq!(r.status(), 401);
        }
        assert!(
            t0.elapsed() < Duration::from_millis(1500),
            "first {LOGIN_FREE_FAILS} failures must not stall (took {:?})",
            t0.elapsed()
        );

        // the next failure stalls >= one ladder step
        let t1 = Instant::now();
        let r = c.post(format!("{base}/ui/login")).json(&wrong).send().await.unwrap();
        assert_eq!(r.status(), 401);
        assert!(
            t1.elapsed() >= Duration::from_millis(LOGIN_DELAY_STEP_MS),
            "delayed after {LOGIN_FREE_FAILS} consecutive failures (took {:?})",
            t1.elapsed()
        );

        // success resets the ladder: the next single miss is instant again
        let ok = json!({ "secret": "test-secret" });
        let r = c.post(format!("{base}/ui/login")).json(&ok).send().await.unwrap();
        assert_eq!(r.status(), 200);
        let t2 = Instant::now();
        let r = c.post(format!("{base}/ui/login")).json(&wrong).send().await.unwrap();
        assert_eq!(r.status(), 401);
        assert!(
            t2.elapsed() < Duration::from_millis(1500),
            "a good login resets the ladder (took {:?})",
            t2.elapsed()
        );
    }

    #[tokio::test]
    async fn login_garbage_body_is_400() {
        let base = spawn(router(node())).await;
        let c = client();
        let r = c
            .post(format!("{base}/ui/login"))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(r#"{"typo": 1}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400);
    }

    #[tokio::test]
    async fn ui_gating_csp_and_assets() {
        let base = spawn(router(node())).await;
        let c = client();

        // login page: public, html, CSP
        let r = c.get(format!("{base}/ui/login")).send().await.unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(
            r.headers().get(reqwest::header::CONTENT_SECURITY_POLICY).unwrap(),
            "default-src 'self'"
        );
        let body = r.text().await.unwrap();
        assert!(body.contains(r#"action="/ui/login""#), "form posts to the login route");

        // assets are gated: no cookie -> 303 to login
        for path in ["/ui/app.js", "/ui/style.css"] {
            let r = c.get(format!("{base}{path}")).send().await.unwrap();
            assert_eq!(r.status(), 303, "{path} gated");
            assert_eq!(r.headers().get(reqwest::header::LOCATION).unwrap(), "/ui/login");
        }

        // garbage cookie does not pass either
        let r = c
            .get(format!("{base}/ui/"))
            .header(reqwest::header::COOKIE, "em_session=00000000000000000000000000000000")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 303);

        // log in, then assets serve with content types + CSP
        let r = c
            .post(format!("{base}/ui/login"))
            .json(&json!({ "secret": "test-secret" }))
            .send()
            .await
            .unwrap();
        let cookie = r
            .headers()
            .get(reqwest::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        let r = c
            .get(format!("{base}/ui/app.js"))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(
            r.headers().get(reqwest::header::CONTENT_TYPE).unwrap(),
            "application/javascript; charset=utf-8"
        );
        assert_eq!(
            r.headers().get(reqwest::header::CONTENT_SECURITY_POLICY).unwrap(),
            "default-src 'self'"
        );

        let r = c
            .get(format!("{base}/ui/style.css"))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(
            r.headers().get(reqwest::header::CONTENT_TYPE).unwrap(),
            "text/css; charset=utf-8"
        );
    }

    // ---------- stage b: dashboard read API ----------

    // EdgeEntry/SiteProbe/ChannelState/DeliveryChannel arrive via the
    // glob `use super::*` above; these are new in the tests only.
    use crate::checks::CheckOutcome;
    use crate::config::{NodeEntry, SshDial};

    /// Log in and return the `em_session=...` cookie pair.
    async fn session(base: &str, c: &reqwest::Client) -> String {
        let r = c
            .post(format!("{base}/ui/login"))
            .json(&json!({ "secret": "test-secret" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        r.headers()
            .get(reqwest::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string()
    }

    /// Fresh tempdir for the events-history tests (pattern: checks.rs).
    fn tmp(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("em-m6b-webui-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Fake-node smoke + secret stripping: a peer carrying key material
    /// and ssh dial params, a recorded probe and a live channel must
    /// come back as the dashboard projection — with ONLY the masked
    /// topic, never the network secret, public key or ssh host.
    #[tokio::test]
    async fn state_projection_strips_secrets_and_masks_topic() {
        let node = node();
        {
            let mut g = node.cfg.write().unwrap();
            g.nodes.push(NodeEntry {
                id: 7,
                name: "peer7".into(),
                public_key: Some("cafebabecafebabecafebabecafebabe01".into()),
                address: Some("peer7.example:8687".into()),
                ssh: Some(SshDial {
                    host: "192.168.99.7".into(),
                    port: 22,
                    user: "root".into(),
                    forward_host: None,
                    forward_port: None,
                }),
            });
            g.edges.push(EdgeEntry { a: 1, b: 7, latency_ms: Some(42) });
        }
        // the "live mesh" bit of the criterion: a recorded probe must
        // surface through the dashboard endpoint
        node.record_own_probe(SiteProbe {
            check_id: "example".into(),
            node_id: 1,
            measured_at: Ts::now(),
            outcome: CheckOutcome::Ok { latency_ms: 128 },
            status: Some(200),
            ip: Some("93.184.216.34".into()),
        });
        *node.channels.write().unwrap() = ChannelState {
            version: 3,
            channel: Some(DeliveryChannel::Ntfy {
                url: "https://push.example.tld".into(),
                topic: "super-secret-topic".into(),
                priority_down: 4,
                priority_recovered: 3,
            }),
        };

        let base = spawn(router(node)).await;
        let c = client();

        // gated exactly like the pages
        let r = c.get(format!("{base}/api/ui/state")).send().await.unwrap();
        assert_eq!(r.status(), 303);
        assert_eq!(r.headers().get(reqwest::header::LOCATION).unwrap(), "/ui/login");

        let cookie = session(&base, &c).await;
        let r = c
            .get(format!("{base}/api/ui/state"))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(r.headers().get(reqwest::header::CACHE_CONTROL).unwrap(), "no-store");
        let body = r.text().await.unwrap();

        // secrets must not leak (assert on the raw JSON text). Note:
        // the "ssh" KEY itself may appear — the sshMATRIX (from/to/
        // outcome, no credentials) is part of the projection; what
        // must be gone are the node-level dial PARAMS below.
        assert!(!body.contains("test-secret"), "network secret");
        assert!(!body.contains("cafebabecafebabecafebabe"), "peer public key");
        assert!(!body.contains("public_key"), "field itself is gone");
        assert!(!body.contains("192.168.99.7"), "ssh dial host");
        assert!(!body.contains("forward_host"), "ssh dial params are gone");
        assert!(!body.contains("super-secret-topic"), "full topic");
        assert!(!body.contains("root"), "ssh user");

        // the masked projection is all there
        assert!(body.contains("\"name\":\"peer7\""), "peer node listed");
        assert!(body.contains("\"address\":\"peer7.example:8687\""), "address kept");
        assert!(body.contains("\"latency_ms\":42"), "edge latency kept");
        assert!(body.contains("\"check_id\":\"example\""), "probe visible");
        assert!(body.contains("\"latency_ms\":128"), "probe latency");
        assert!(body.contains("\"topic\":\"sup…\""), "masked topic (3 chars + ellipsis)");
        assert!(body.contains("\"version\":3"), "channel version");
        assert!(body.contains("\"from\":1"), "self id");
    }

    /// The tail semantics: file order, garbage skipped and counted,
    /// missing file = empty, limit keeps the LAST events.
    #[test]
    fn events_tail_tolerates_garbage_and_caps_limit() {
        let dir = tmp("tail");
        let path = dir.join("events.jsonl");

        // missing file: empty, not an error
        let (evs, dropped) = events_tail(&path, 200);
        assert!(evs.is_empty());
        assert_eq!(dropped, 0);

        let mk = |ms: u64, target: &str| {
            format!(r#"{{"at_ms":{ms},"target":"{target}","change":"down","detail":null}}"#)
        };
        std::fs::write(
            &path,
            format!("{}\nnot json\n\n{{broken\n{}\n", mk(1, "site:a"), mk(2, "site:b")),
        )
        .unwrap();
        let (evs, dropped) = events_tail(&path, 200);
        assert_eq!(evs.len(), 2, "only the parseable lines");
        assert_eq!(dropped, 2, "stray lines counted, empty line skipped");
        assert_eq!((evs[0].at_ms, evs[1].at_ms), (1, 2), "file order preserved");

        let (evs, _) = events_tail(&path, 1);
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].at_ms, 2, "the tail keeps the newest end");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Integration: the events endpoint serves from the dir implied by
    /// `persist_path`, newest first, gated by the session cookie, and
    /// answers valid JSON for a missing/garbage history file.
    #[tokio::test]
    async fn events_endpoint_tolerant_gated_and_newest_first() {
        let dir = tmp("endpoint");
        let node = Arc::new(NodeState::with_persist(
            NetworkConfig::bootstrap("test-secret".into(), "n1".into()),
            dir.join("network.toml"),
        ));
        let base = spawn(router(node)).await;
        let c = client();

        let r = c.get(format!("{base}/api/ui/events")).send().await.unwrap();
        assert_eq!(r.status(), 303, "gated like everything else");
        assert_eq!(r.headers().get(reqwest::header::LOCATION).unwrap(), "/ui/login");

        let cookie = session(&base, &c).await;

        // no logs/ dir yet: valid empty JSON, not an error
        let r = c
            .get(format!("{base}/api/ui/events"))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(r.headers().get(reqwest::header::CACHE_CONTROL).unwrap(), "no-store");
        let v: serde_json::Value = r.json().await.unwrap();
        assert_eq!(v["events"].as_array().unwrap().len(), 0);
        assert_eq!(v["dropped"], 0);

        // a history with real + garbage lines
        std::fs::create_dir_all(dir.join("logs")).unwrap();
        std::fs::write(
            dir.join("logs").join("events.jsonl"),
            concat!(
                r#"{"at_ms":100,"target":"site:a","change":"down","detail":"timeout"}"#, "\n",
                "garbage line\n",
                r#"{"at_ms":200,"target":"node:7","change":"recovered","detail":null}"#, "\n",
            ),
        )
        .unwrap();
        let r = c
            .get(format!("{base}/api/ui/events"))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let v: serde_json::Value = r.json().await.unwrap();
        let evs = v["events"].as_array().unwrap();
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[0]["at_ms"], 200, "newest first");
        assert_eq!(evs[0]["target"], "node:7");
        assert_eq!(evs[1]["detail"], "timeout");
        assert_eq!(v["dropped"], 1, "garbage counted");

        // ?limit=1 keeps just the newest
        let r = c
            .get(format!("{base}/api/ui/events?limit=1"))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        let v: serde_json::Value = r.json().await.unwrap();
        let evs = v["events"].as_array().unwrap();
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0]["at_ms"], 200);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The dashboard assets must actually poll the stage-b API and
    /// carry the tab skeleton — guards against a stale skeleton after
    /// a botched stage-b UI edit (CSP forbids inline, so the markers
    /// live in the served files themselves).
    #[tokio::test]
    async fn dashboard_assets_poll_the_stage_b_api() {
        let base = spawn(router(node())).await;
        let c = client();
        let cookie = session(&base, &c).await;

        let r = c
            .get(format!("{base}/ui/app.js"))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let js = r.text().await.unwrap();
        assert!(js.contains("/api/ui/state"), "polls state");
        assert!(js.contains("/api/ui/events"), "polls events");
        assert!(!js.contains("innerHTML"), "DOM built via textContent only");

        let r = c
            .get(format!("{base}/ui/"))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let html = r.text().await.unwrap();
        assert!(html.contains("data-tab=\"nodes\""), "nodes tab");
        assert!(html.contains("data-tab=\"checks\""), "checks tab");
        assert!(html.contains("data-tab=\"events\""), "events tab");
        assert!(!html.contains("<script>"), "no inline scripts (CSP)");
    }

    // ---------- stage c: channel proxy + local checks CRUD ----------

    /// The happy path of the channel proxy: the webui route (cookie
    /// session) forwards to the REAL wire route of the same process
    /// with an in-process X-Em-Token. On the parent: set → 200 with
    /// version+1 and the MASKED topic (the wire reply's full topic
    /// must never reach the browser), set again → version+2, clear →
    /// version+3 with the channel gone.
    #[tokio::test]
    async fn channel_proxy_set_clear_and_masked_topic() {
        let n = node();
        *n.parent.write().unwrap() = Some(1); // self_id is 1 -> we ARE the parent
        let mesh_base = spawn(mesh_router(n.clone())).await;
        let mesh_addr = mesh_base.trim_start_matches("http://").to_string();
        let base = spawn(router_with_wire(n.clone(), mesh_addr)).await;
        let c = client();
        let cookie = session(&base, &c).await;

        let set = json!({
            "kind": "ntfy",
            "url": "https://push.example.tld",
            "topic": "super-secret-topic",
            "priority_down": 4,
            "priority_recovered": 3,
        });

        // gated like everything else under /api/ui
        let r = c
            .post(format!("{base}/api/ui/channel"))
            .json(&set)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 303);

        // set on the parent -> 200, version 1, masked topic
        let r = c
            .post(format!("{base}/api/ui/channel"))
            .header(reqwest::header::COOKIE, &cookie)
            .json(&set)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(r.headers().get(reqwest::header::CACHE_CONTROL).unwrap(), "no-store");
        let body = r.text().await.unwrap();
        assert!(body.contains("\"version\":1"), "{body}");
        assert!(body.contains("\"topic\":\"sup…\""), "masked: {body}");
        assert!(!body.contains("super-secret-topic"), "the full topic NEVER reaches the browser");
        assert_eq!(n.channels.read().unwrap().version, 1, "the wire route really applied it");

        // replace (full retyping — the UI cannot read the old topic)
        let set2 = json!({
            "kind": "ntfy",
            "url": "https://push2.example.tld",
            "topic": "another-secret-topic",
        });
        let r = c
            .post(format!("{base}/api/ui/channel"))
            .header(reqwest::header::COOKIE, &cookie)
            .json(&set2)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let body = r.text().await.unwrap();
        assert!(body.contains("\"version\":2"), "{body}");
        assert!(body.contains("ano…"), "masked new topic: {body}");
        assert!(!body.contains("another-secret-topic"));

        // clear -> version 3, no channel
        let r = c
            .delete(format!("{base}/api/ui/channel"))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let body = r.text().await.unwrap();
        assert!(body.contains("\"version\":3"), "{body}");
        assert!(!body.contains("\"channel\":"), "cleared state carries no channel: {body}");
        assert!(n.channels.read().unwrap().channel.is_none());
    }

    /// The non-parent case: the wire route's 409 and its explanation
    /// text pass through the proxy verbatim; nothing was applied.
    #[tokio::test]
    async fn channel_proxy_non_parent_409_with_text() {
        let n = node(); // parent stays None -> NOT the parent
        let mesh_base = spawn(mesh_router(n.clone())).await;
        let mesh_addr = mesh_base.trim_start_matches("http://").to_string();
        let base = spawn(router_with_wire(n, mesh_addr)).await;
        let c = client();
        let cookie = session(&base, &c).await;

        let r = c
            .post(format!("{base}/api/ui/channel"))
            .header(reqwest::header::COOKIE, &cookie)
            .json(&json!({"kind": "ntfy", "url": "https://x.tld", "topic": "t"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 409);
        let text = r.text().await.unwrap();
        assert!(text.contains("parent"), "the wire explanation passes through: {text}");
    }

    /// The stage-c criterion, end to end: add a check through the
    /// dashboard → network.toml on disk changes AND the restarted
    /// engine really probes it; remove it → the file loses the
    /// `[[checks]]` table and the check disappears from the
    /// dashboard state.
    #[tokio::test]
    async fn check_crud_updates_disk_config_and_engine_picks_it_up() {
        let dir = tmp("crud");

        // a local always-ok target (checks.rs test pattern)
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tport = target.local_addr().unwrap().port();
        tokio::spawn(async move {
            axum::serve(
                target,
                axum::Router::new().route("/ok", axum::routing::get(|| async { "fine" })),
            )
            .await
            .unwrap();
        });

        let cfg = NetworkConfig::bootstrap("test-secret".into(), "n1".into());
        cfg.save(&dir.join("network.toml")).unwrap();
        let node = Arc::new(NodeState::with_persist(cfg, dir.join("network.toml")));
        let base = spawn(router(node.clone())).await;
        let c = client();
        let cookie = session(&base, &c).await;

        // ---- add: 200, disk changed, engine restarted on the new spec
        let r = c
            .put(format!("{base}/api/ui/checks"))
            .header(reqwest::header::COOKIE, &cookie)
            .json(&json!({
                "name": "crud1",
                "url": format!("http://127.0.0.1:{tport}/ok"),
                "interval": 1,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let body = r.text().await.unwrap();
        assert!(body.contains("\"name\":\"crud1\""), "reply carries the spec list: {body}");

        let disk = std::fs::read_to_string(dir.join("network.toml")).unwrap();
        assert!(disk.contains("[[checks]]") && disk.contains("crud1"), "file on disk changed");
        assert!(!disk.contains("revision = 2"), "check edits never bump the admin revision");

        async fn state_json(base: &str, c: &reqwest::Client, cookie: &str) -> serde_json::Value {
            c.get(format!("{base}/api/ui/state"))
                .header(reqwest::header::COOKIE, cookie)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap()
        }
        let mut seen = false;
        for _ in 0..100 {
            let st = state_json(&base, &c, &cookie).await;
            let has = st["probes"]
                .as_array()
                .map(|p| p.iter().any(|x| x["check_id"] == "crud1"))
                .unwrap_or(false);
            let listed = st["checks"]
                .as_array()
                .map(|p| p.iter().any(|x| x["name"] == "crud1"))
                .unwrap_or(false);
            if has && listed {
                seen = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        }
        assert!(seen, "the restarted engine probes the new check (probe in /api/ui/state)");

        // ---- remove: 200, disk section gone, probe rows purged
        let r = c
            .delete(format!("{base}/api/ui/checks?name=crud1"))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let disk = std::fs::read_to_string(dir.join("network.toml")).unwrap();
        assert!(!disk.contains("crud1"), "spec removed from disk");
        assert!(!disk.contains("[[checks]]"), "empty table disappears (skip_serializing_if)");

        let mut gone = false;
        for _ in 0..100 {
            let st = state_json(&base, &c, &cookie).await;
            let has = st["probes"]
                .as_array()
                .map(|p| p.iter().any(|x| x["check_id"] == "crud1"))
                .unwrap_or(false);
            let listed = st["checks"]
                .as_array()
                .map(|p| p.iter().any(|x| x["name"] == "crud1"))
                .unwrap_or(false);
            if !has && !listed {
                gone = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        }
        assert!(gone, "the removed check disappears from the dashboard");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Cheap guards: a check needs a name and an http(s) url; deleting
    /// an unknown name is a 404, not a silent ok.
    #[tokio::test]
    async fn check_put_validation_and_delete_unknown() {
        let base = spawn(router(node())).await;
        let c = client();
        let cookie = session(&base, &c).await;

        for bad in [
            json!({"name": "   ", "url": "http://x.example/"}),
            json!({"name": "ok", "url": "ftp://x.example/"}),
            json!({"name": "ok", "url": ""}),
        ] {
            let r = c
                .put(format!("{base}/api/ui/checks"))
                .header(reqwest::header::COOKIE, &cookie)
                .json(&bad)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 400, "rejected: {bad}");
        }

        let r = c
            .delete(format!("{base}/api/ui/checks?name=nope"))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 404);
    }

    /// The dashboard assets must carry the stage-c controls (forms for
    /// check add/remove and channel set/delete) — same marker-string
    /// approach as the stage-b asset test.
    #[tokio::test]
    async fn dashboard_assets_carry_stage_c_controls() {
        let base = spawn(router(node())).await;
        let c = client();
        let cookie = session(&base, &c).await;

        let r = c
            .get(format!("{base}/ui/app.js"))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        let js = r.text().await.unwrap();
        assert!(js.contains("/api/ui/checks"), "check CRUD wired");
        assert!(js.contains("/api/ui/channel"), "channel CRUD wired");

        let r = c
            .get(format!("{base}/ui/"))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        let html = r.text().await.unwrap();
        assert!(html.contains("id=\"check-add\""), "check form present");
        assert!(html.contains("id=\"channel-set\""), "channel form present");
        assert!(html.contains("чеки применяются на этой ноде"), "the local-apply caveat is shown");
        assert!(!html.contains("<script>"), "no inline scripts (CSP)");
    }

    // ---------- regression: the merged mesh router ----------

    #[tokio::test]
    async fn mesh_router_token_api_and_ui_coexist() {
        // transport::router now merges webui::router — the X-Em-Token
        // wire protocol must behave exactly as before, and /ui/login
        // must answer on the same port.
        let base = spawn(mesh_router(node())).await;
        let c = client();

        let r = c.get(format!("{base}/api/state")).send().await.unwrap();
        assert_eq!(r.status(), 401, "no token -> 401, as always");

        let nc = NodeClient::new("test-secret".into(), 1);
        let addr = base.trim_start_matches("http://").to_string();
        let snap = nc.state(&addr).await.unwrap();
        assert_eq!(snap.from, 1, "valid token still gets the snapshot");

        let r = c.get(format!("{base}/ui/login")).send().await.unwrap();
        assert_eq!(r.status(), 200, "webui mounted on the mesh router");
    }

    #[tokio::test]
    async fn standalone_root_redirects_to_ui() {
        let base = spawn(standalone_router(node())).await;
        let c = client();
        let r = c.get(format!("{base}/")).send().await.unwrap();
        assert_eq!(r.status(), 303);
        assert_eq!(r.headers().get(reqwest::header::LOCATION).unwrap(), "/ui/");
    }
}
