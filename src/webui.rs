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

use crate::crypto;
use crate::transport::NodeState;
use axum::{
    body::Bytes,
    extract::{Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Redirect, Response},
    routing::get,
    Json, Router,
};
use hmac::{Hmac, Mac};
use serde_json::json;
use sha2::Sha256;
use std::net::SocketAddr;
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
/// the random session salt and the login rate-limit ladder.
pub struct WebUi {
    pub node: Arc<NodeState>,
    salt: String,
    gate: Mutex<LoginGate>,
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
        Self {
            node,
            salt: crypto::random_hex(16),
            gate: Mutex::new(LoginGate::default()),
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
/// by the `/` compass (parent redirect) finds the login page.
pub fn router(node: Arc<NodeState>) -> Router {
    let web = Arc::new(WebUi::new(node));
    let guarded = Router::new()
        .route("/ui", get(index_page))
        .route("/ui/", get(index_page))
        .route("/ui/app.js", get(app_js))
        .route("/ui/style.css", get(style_css))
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
