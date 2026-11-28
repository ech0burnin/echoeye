//! M4.2-c: integration tests for network delivery channels — task
//! folder `m42-channels`, roadmap label M4.4. TWO real nodes gossip,
//! and every scenario below drives the whole "parent channel-set ->
//! gossip spread -> subordinate pushes" arc through production code
//! only.
//!
//! Harness: the m32 two-node mesh shape — each node lives on its own
//! single-worker runtime with the REAL axum server and the REAL
//! gossip/election loop; killing the runtime drops every socket at
//! once. On top of it, the m41 push pipeline: a check engine with the
//! event recorder attached and the forwarder wired by `cli::wire_ntfy`
//! — the exact `cli::run` call — plus a hand-rolled fake ntfy on
//! loopback with TWO topic routes and a flippable HTTP check target on
//! a pre-bound listener. Every wait goes through `poll_until` at an
//! observable precondition: probe rings, channel state, captured
//! pushes, events.jsonl. Never a blind sleep.
//!
//! Scenarios proven here, end to end:
//!
//! 1. **spread**: `channel-set` through the REAL HTTP endpoint on the
//!    parent (self_id=1) reaches the subordinate via gossip rounds; a
//!    confirmed down on the subordinate pushes into the NETWORK topic
//!    with the title carrying `— parent n1` (the parent's own push has
//!    no self-reference suffix);
//! 2. **monotonicity**: with the subordinate directly seeded at
//!    version 900, an incoming version 5 (delivered through the real
//!    gossip handler AND through the natural loop rounds of a parent
//!    stuck at 5) is ignored — version stays 900, channel unchanged,
//!    while the parent converges UP to 900;
//! 3. **local override**: a local `[ntfy]` section (test-topic-2) on
//!    the subordinate beats the live network channel — its push lands
//!    in topic-2 while the parent keeps pushing into the network topic
//!    (proof the network topic is alive, not dead-routed-around);
//! 4. **legacy wire**: a message serialized WITHOUT the `channels` key
//!    (what a pre-M4.4 binary sends — verified on the wire value, not
//!    assumed) parses and merges as a no-op on both nodes, the channel
//!    state survives, and natural gossip rounds keep completing;
//! 5. **clear**: `DELETE /api/channel` on the parent stops pushes on
//!    BOTH nodes (no local override anywhere) while confirmed events
//!    keep landing in events.jsonl — observation never depends on
//!    delivery.
//!
//! No new dependencies, no real servers: only 127.0.0.1 and the
//! fictional topics `test-topic` / `test-topic-2`.
//!
//! Harness note: the check spec is deref-cloned before it moves into
//! the engine's spawned task — a bare `.clone()` on the `&HttpCheckSpec`
//! copies the reference and trips E0521 at the `rt.spawn` boundary.

use echoeye::channels::{ChannelState, DeliveryChannel};
use echoeye::checks::{CheckOutcome, CheckRecord, Engine, HttpCheckSpec, SiteProbe};
use echoeye::config::{EdgeEntry, NetworkConfig, NodeEntry};
use echoeye::events::{Event, EventChange};
use echoeye::ntfy::NtfySection;
use echoeye::transport::{self, GossipMessage, NodeClient, NodeState};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::runtime::Runtime;

const THRESHOLD: u32 = 2;
const PHASE_DEADLINE: Duration = Duration::from_secs(35);
const POLL_STEP: Duration = Duration::from_millis(250);
/// Node names — the parent is `n1`, its pushes title the suffix `— parent n1`.
const PARENT_NAME: &str = "n1";
/// The network channel's topic (fictional, fake ntfy route).
const NET_TOPIC: &str = "test-topic";
/// The subordinate's local-override topic (fictional, fake ntfy route).
const LOCAL_TOPIC: &str = "test-topic-2";
const CHECK: &str = "chan-site";
const TARGET_STR: &str = "site:chan-site";

static DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

fn unix_ms_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Fresh tempdir per node (parallel tests would collide otherwise); the
/// `logs` subdir mirrors the daemon layout (`<dir>/logs/events.jsonl`).
fn tmp(tag: &str) -> PathBuf {
    let n = DIR_SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("em-m42c-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("logs")).expect("tempdir");
    d
}

/// Read events.jsonl STRICTLY: every non-empty line must parse as an
/// [`Event`] or the test panics — same contract as the m37/m41 harness.
/// A missing file is an empty history.
fn read_events(path: &Path) -> Vec<Event> {
    let raw = match std::fs::read_to_string(path) {
        Ok(r) => r,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for (i, line) in raw.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Event>(line) {
            Ok(ev) => out.push(ev),
            Err(e) => panic!(
                "events.jsonl:{} is not a valid event line ({e}): {line:?}",
                i + 1
            ),
        }
    }
    out
}

fn has_change(evs: &[Event], target: &str, change: EventChange) -> bool {
    evs.iter().any(|e| e.target == target && e.change == change)
}

async fn poll_until<F, Fut, D, DFut>(what: &str, mut check: F, mut diag: D)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
    D: FnMut() -> DFut,
    DFut: Future<Output = String>,
{
    let t0 = Instant::now();
    loop {
        if check().await {
            return;
        }
        assert!(
            t0.elapsed() < PHASE_DEADLINE,
            "timed out waiting for: {what} (elapsed {:?})\n{}",
            t0.elapsed(),
            diag().await
        );
        tokio::time::sleep(POLL_STEP).await;
    }
}

// ---------- loopback servers (no new deps, m41 shapes) ----------

/// Flippable HTTP target: 200 "ok" while the flag is set, 500 once it
/// is cleared. Bound BEFORE any node exists, so the harness never
/// races a listener.
async fn flippable_http(l: TcpListener, flag: Arc<AtomicBool>) {
    while let Ok((mut sock, _)) = l.accept().await {
        let mut req = [0u8; 1024];
        let _ = sock.read(&mut req).await;
        let resp = if flag.load(Ordering::Relaxed) {
            "HTTP/1.0 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        } else {
            "HTTP/1.0 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        };
        let _ = sock.write_all(resp.as_bytes()).await;
    }
}

/// What the fake ntfy captured (header publish form): request path +
/// `Title`/`Priority`/`Tags` headers + the plain-text body.
#[derive(Debug, Clone)]
struct Captured {
    path: String,
    title: Option<String>,
    priority: Option<u8>,
    tags: Vec<String>,
    message: String,
}

/// Decode one header value as UTF-8: `to_str` rejects non-ASCII
/// obs-text such as the "—" of a parent-suffixed title.
fn header_str(h: &axum::http::HeaderMap, name: &str) -> Option<String> {
    h.get(name).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
}

/// HeaderMap → one captured push (priority parsed, tags split from
/// the CSV header, absent fields stay None/empty).
fn captured_from(path: &str, headers: &axum::http::HeaderMap, body: String) -> Captured {
    Captured {
        path: path.to_string(),
        title: header_str(headers, "title"),
        priority: header_str(headers, "priority").and_then(|v| v.parse().ok()),
        tags: header_str(headers, "tags")
            .map(|v| {
                v.split(',')
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default(),
        message: body,
    }
}

fn snapshot(sink: &Arc<Mutex<Vec<Captured>>>) -> Vec<Captured> {
    sink.lock().unwrap().clone()
}

/// Fake ntfy on loopback with TWO topic routes (`/test-topic` and
/// `/test-topic-2`), one shared capture sink — a single server is enough
/// to prove WHICH topic a node picked. Captures happen before the
/// status decision (m41 semantics kept).
async fn spawn_fake_ntfy(healthy: Arc<AtomicBool>) -> (u16, Arc<Mutex<Vec<Captured>>>) {
    let sink: Arc<Mutex<Vec<Captured>>> = Arc::new(Mutex::new(Vec::new()));
    let sink_a = sink.clone();
    let healthy_a = healthy.clone();
    let sink_b = sink.clone();
    let healthy_b = healthy;
    let routes = axum::Router::new()
        .route(
            "/test-topic",
            axum::routing::post(
                move |uri: axum::http::Uri, headers: axum::http::HeaderMap, body: String| {
                    let sink = sink_a.clone();
                    let healthy = healthy_a.clone();
                    async move {
                        sink.lock()
                            .unwrap()
                            .push(captured_from(uri.path(), &headers, body));
                        if healthy.load(Ordering::Relaxed) {
                            axum::http::StatusCode::OK
                        } else {
                            axum::http::StatusCode::INTERNAL_SERVER_ERROR
                        }
                    }
                },
            ),
        )
        .route(
            "/test-topic-2",
            axum::routing::post(
                move |uri: axum::http::Uri, headers: axum::http::HeaderMap, body: String| {
                    let sink = sink_b.clone();
                    let healthy = healthy_b.clone();
                    async move {
                        sink.lock()
                            .unwrap()
                            .push(captured_from(uri.path(), &headers, body));
                        if healthy.load(Ordering::Relaxed) {
                            axum::http::StatusCode::OK
                        } else {
                            axum::http::StatusCode::INTERNAL_SERVER_ERROR
                        }
                    }
                },
            ),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
    (port, sink)
}

// ---------- two-node mesh harness (m32 shapes) ----------

struct Node {
    id: u32,
    addr: String,
    state: Arc<NodeState>,
    events_path: PathBuf,
    engine: Option<Arc<Engine>>,
    rt: Option<Runtime>,
}

impl Node {
    /// Kill the node's whole runtime: server, gossip, forwarder and
    /// check engine all drop at once — the m27/m32 lesson.
    fn kill(&mut self) {
        if let Some(rt) = self.rt.take() {
            rt.shutdown_timeout(Duration::from_millis(0));
        }
    }

    /// Current replicated channel state (direct read of the live node).
    fn channels(&self) -> ChannelState {
        self.state.channels.read().unwrap().clone()
    }

    fn parent(&self) -> Option<u32> {
        *self.state.parent.read().unwrap()
    }
}

struct Mesh {
    /// nodes[0] = n1 (self_id 1, the expected parent), nodes[1] = n2.
    nodes: Vec<Node>,
}

impl Mesh {
    fn n1(&self) -> &Node {
        &self.nodes[0]
    }

    fn n2(&self) -> &Node {
        &self.nodes[1]
    }

    fn kill_all(&mut self) {
        for n in &mut self.nodes {
            n.kill();
        }
    }
}

/// Shared two-node config: real addresses (both gossip listeners are
/// bound before any node starts), 1s gossip, monitors off except the
/// caller's check, threshold 2, names n1/n2 so the push title suffix
/// reads `— parent n1`.
fn mesh_cfg(
    secret: &str,
    self_id: u32,
    addrs: &[String; 2],
    check: Option<&HttpCheckSpec>,
    n2_local_ntfy: Option<NtfySection>,
) -> NetworkConfig {
    let mut cfg = NetworkConfig::bootstrap(secret.to_string(), format!("n{self_id}"));
    cfg.self_id = self_id;
    cfg.net.gossip_interval_secs = 1;
    cfg.net.ssh_check_interval_secs = 0;
    cfg.net.docker_check_interval_secs = 0;
    cfg.net.flap_fail_threshold = THRESHOLD;
    cfg.nodes = vec![
        NodeEntry {
            id: 1,
            name: PARENT_NAME.into(),
            public_key: None,
            address: Some(addrs[0].clone()),
            ssh: None,
        },
        NodeEntry {
            id: 2,
            name: "n2".into(),
            public_key: None,
            address: Some(addrs[1].clone()),
            ssh: None,
        },
    ];
    cfg.edges = vec![EdgeEntry { a: 1, b: 2, latency_ms: None }];
    cfg.checks = check.cloned().into_iter().collect();
    cfg.ntfy = if self_id == 2 { n2_local_ntfy } else { None };
    cfg.recompute_hash();
    cfg
}

/// Bind both gossip listeners up front, then start each node on its own
/// single-worker runtime: real axum server, real gossip/election loop,
/// forwarder wired by `cli::wire_ntfy` (the exact `cli::run` call, same
/// ordering: event log armed BEFORE the tap, tap BEFORE the engine),
/// and the m41-shaped check engine when a check is given. Everything a
/// node owns dies with its runtime.
async fn spawn_mesh(
    tag: &str,
    secret: &str,
    check: Option<&HttpCheckSpec>,
    n2_local_ntfy: Option<NtfySection>,
) -> Mesh {
    let mut listeners = Vec::with_capacity(2);
    let mut addrs = Vec::with_capacity(2);
    for _ in 0..2 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        addrs.push(format!("127.0.0.1:{}", l.local_addr().unwrap().port()));
        listeners.push(l);
    }
    let addrs: [String; 2] = [addrs[0].clone(), addrs[1].clone()];

    let mut nodes = Vec::with_capacity(2);
    for (idx, listener) in listeners.into_iter().enumerate() {
        let id = idx as u32 + 1;
        let cfg = mesh_cfg(secret, id, &addrs, check, n2_local_ntfy.clone());
        let dir = tmp(&format!("{tag}-n{id}"));
        let events_path = dir.join("logs").join("events.jsonl");

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("node runtime");
        let state = Arc::new(NodeState::new(cfg.clone()));
        state.enable_events_log(events_path.clone());

        let srv_state = state.clone();
        rt.spawn(async move {
            axum::serve(listener, transport::router(srv_state))
                .await
                .expect("node server");
        });
        // The cli::run wiring, verbatim placement (after the event log,
        // before any monitor loop): M4.4 subscribes unconditionally.
        let wire_state = state.clone();
        let wire_cfg = cfg.clone();
        rt.spawn(async move {
            let _ = echoeye::cli::wire_ntfy(&wire_state, &wire_cfg);
        });
        // gossip + election loop (production path)
        let loop_state = state.clone();
        rt.spawn(async move {
            transport::spawn_gossip_loop(loop_state);
        });
        // check engine (m41 harness shape = the daemon's own wiring)
        let engine = check.map(|spec| {
            let self_id = state.cfg.read().unwrap().self_id;
            let sink_state = state.clone();
            let engine = Arc::new(
                Engine::new(10, THRESHOLD)
                    .with_events(state.events.clone())
                    .with_sink(Arc::new(move |rec: &CheckRecord| {
                        sink_state.record_own_probe(SiteProbe {
                            check_id: rec.check.clone(),
                            node_id: self_id,
                            measured_at: rec.at,
                            outcome: rec.outcome.clone(),
                            status: rec.status,
                            ip: rec.ip.clone(),
                        });
                    })),
            );
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let e = engine.clone();
            // Deref-clone: a bare `.clone()` on the &HttpCheckSpec
            // parameter copies the REFERENCE, and it then escapes into
            // the spawned 'static future (E0521) — the m41 harness
            // clones the owned spec instead.
            let spec = (*spec).clone();
            rt.spawn(async move {
                e.run(vec![spec], shutdown_rx).await;
            });
            // Same as the daemon: keep the sender alive for the node's lifetime.
            std::mem::forget(shutdown_tx);
            engine
        });

        nodes.push(Node {
            id,
            addr: addrs[idx].clone(),
            state,
            events_path,
            engine,
            rt: Some(rt),
        });
    }
    Mesh { nodes }
}

// ---------- shared probes / observation helpers ----------

/// Consecutive failures at the tail of a check's history ring.
async fn consec_fails(engine: &Engine, name: &str) -> u32 {
    let hs = engine.histories.lock().await;
    match hs.get(name) {
        Some(h) => h.lock().await.consecutive_fails(),
        None => 0,
    }
}

/// True when the newest record of a check is an Ok.
async fn last_probe_ok(engine: &Engine, name: &str) -> bool {
    let hs = engine.histories.lock().await;
    match hs.get(name) {
        Some(h) => matches!(
            h.lock().await.recent().back(),
            Some(rec) if matches!(rec.outcome, CheckOutcome::Ok { .. })
        ),
        None => false,
    }
}

/// The parent id a node's /api/health reports (post-stability-gate).
async fn health_parent(obs: &NodeClient, addr: &str) -> Option<u32> {
    obs.health(addr)
        .await
        .ok()
        .and_then(|h| h["parent"]["id"].as_u64().map(|v| v as u32))
}

/// The gossip evidence timestamp a node holds for `peer` (0 = none) —
/// the observable proof that real gossip rounds complete.
async fn seen_at(obs: &NodeClient, addr: &str, peer: u32) -> u64 {
    match obs.state(addr).await {
        Ok(snap) => snap
            .seen
            .iter()
            .find(|s| s.id == peer)
            .map(|s| s.at_ms)
            .unwrap_or(0),
        Err(_) => 0,
    }
}

/// Topic of a channel state, if any (test topics only — diagnostics may
/// print it verbatim, they are fictional).
fn topic_of(st: &ChannelState) -> Option<String> {
    st.channel
        .as_ref()
        .map(|DeliveryChannel::Ntfy { topic, .. }| topic.clone())
}

fn net_channel(ntfy_port: u16, topic: &str) -> DeliveryChannel {
    DeliveryChannel::Ntfy {
        url: format!("http://127.0.0.1:{ntfy_port}"),
        topic: topic.into(),
        priority_down: 4,
        priority_recovered: 3,
    }
}

fn local_ntfy(ntfy_port: u16, topic: &str) -> NtfySection {
    NtfySection {
        url: format!("http://127.0.0.1:{ntfy_port}"),
        topic: topic.into(),
        priority_down: 4,
        priority_recovered: 3,
    }
}

async fn mesh_diag(mesh: &Mesh, obs: &NodeClient, sink: &Arc<Mutex<Vec<Captured>>>) -> String {
    let mut out = String::from("diagnostics:\n");
    out += &format!("pushes so far: {:?}\n", snapshot(sink));
    for n in &mesh.nodes {
        let ch = n.channels();
        out += &format!(
            "  n{} [{}] parent={:?} channels v{} topic={:?} events={} (down={}, recovered={})\n",
            n.id,
            if n.rt.is_some() { "up" } else { "dead" },
            n.parent(),
            ch.version,
            topic_of(&ch),
            read_events(&n.events_path).len(),
            read_events(&n.events_path)
                .iter()
                .filter(|e| e.target == TARGET_STR && e.change == EventChange::Down)
                .count(),
            read_events(&n.events_path)
                .iter()
                .filter(|e| e.target == TARGET_STR && e.change == EventChange::Recovered)
                .count(),
        );
        if let Ok(snap) = obs.state(&n.addr).await {
            out += &format!("    seen: {:?}\n", snap.seen);
        } else {
            out += "    seen: (unreachable)\n";
        }
    }
    out
}

/// Wait until both nodes report the elected parent n1 (id 1) — the
/// precondition for every channel-set (the endpoint 409s otherwise).
async fn wait_election(mesh: &Mesh, obs: &NodeClient, sink: &Arc<Mutex<Vec<Captured>>>) {
    poll_until(
        "both nodes converged on parent n1 (id 1)",
        || async {
            health_parent(obs, &mesh.n1().addr).await == Some(1)
                && health_parent(obs, &mesh.n2().addr).await == Some(1)
        },
        || mesh_diag(mesh, obs, sink),
    )
    .await;
}

/// Wait until both engines recorded a healthy baseline probe.
async fn wait_baseline(mesh: &Mesh, obs: &NodeClient, sink: &Arc<Mutex<Vec<Captured>>>) {
    let e1 = mesh.n1().engine.as_ref().expect("n1 engine");
    let e2 = mesh.n2().engine.as_ref().expect("n2 engine");
    poll_until(
        "both nodes recorded a baseline Ok probe",
        || async { last_probe_ok(e1, CHECK).await && last_probe_ok(e2, CHECK).await },
        || mesh_diag(mesh, obs, sink),
    )
    .await;
}

// =====================================================================
// 1. Spread: channel-set via the REAL endpoint on the parent rides the
//    gossip rounds to the subordinate; its confirmed down pushes into
//    the NETWORK topic and the title carries `— parent n1`. The
//    parent's own push goes to the same topic WITHOUT the self-suffix.
// =====================================================================
#[tokio::test]
async fn channel_set_on_parent_spreads_and_subordinate_pushes_with_parent_title() {
    let secret = "m42c-spread";

    let flag = Arc::new(AtomicBool::new(true));
    let tl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = tl.local_addr().unwrap().port();
    tokio::spawn(flippable_http(tl, flag.clone()));

    let (ntfy_port, sink) = spawn_fake_ntfy(Arc::new(AtomicBool::new(true))).await;

    let check = HttpCheckSpec {
        name: CHECK.into(),
        url: format!("http://127.0.0.1:{target_port}/health"),
        expect: Some(200),
        interval: Some(1),
        timeout: Some(1),
    };
    let mut mesh = spawn_mesh("spread", secret, Some(&check), None).await;
    let obs = NodeClient::new(secret.into(), 99);

    wait_baseline(&mesh, &obs, &sink).await;
    assert!(snapshot(&sink).is_empty(), "healthy baseline must not push");
    wait_election(&mesh, &obs, &sink).await;

    // channel-set through the real HTTP endpoint, on the parent only.
    let st = obs
        .set_channel(&mesh.n1().addr, &net_channel(ntfy_port, NET_TOPIC))
        .await
        .expect("channel-set on the parent must succeed");
    assert_eq!(st.version, 1, "the parent bumps from unknown to v1");
    assert_eq!(topic_of(&st).as_deref(), Some(NET_TOPIC));
    poll_until(
        "the subordinate learned the channel via gossip",
        || async { mesh.n2().channels().version >= 1 },
        || mesh_diag(&mesh, &obs, &sink),
    )
    .await;

    // Down: BOTH nodes observe, confirm and push — into the NETWORK
    // topic, because neither has a local [ntfy].
    flag.store(false, Ordering::Relaxed);
    poll_until(
        "both down pushes captured",
        || async { snapshot(&sink).len() == 2 },
        || mesh_diag(&mesh, &obs, &sink),
    )
    .await;
    {
        let pushes = snapshot(&sink);
        assert!(
            pushes.iter().all(|p| p.path == format!("/{NET_TOPIC}")),
            "every push must go to the NETWORK topic: {pushes:?}"
        );
        let sub = pushes
            .iter()
            .find(|p| p.title.as_deref().is_some_and(|t| t.starts_with("echoeye n2:")))
            .expect("the subordinate pushed");
        assert_eq!(
            sub.title.as_deref(),
            Some(format!("echoeye n2: DOWN {TARGET_STR} — parent {PARENT_NAME}").as_str()),
            "the subordinate's title carries the parent routing hint"
        );
        assert_eq!(sub.path, format!("/{NET_TOPIC}"));
        assert_eq!(sub.priority, Some(4), "down pushes at priority 4");
        assert_eq!(sub.tags, ["rotating_light"], "confirmed down keeps the siren tag");
        assert!(
            sub.message.contains("500"),
            "down body carries the failure detail: {:?}",
            sub.message
        );
        let par = pushes
            .iter()
            .find(|p| p.title.as_deref().is_some_and(|t| t.starts_with("echoeye n1:")))
            .expect("the parent pushed its own observation too");
        assert_eq!(
            par.title.as_deref(),
            Some(format!("echoeye n1: DOWN {TARGET_STR}").as_str()),
            "a parent never titles itself as its own parent"
        );
    }
    // Confirmed transitions are durable on both nodes regardless.
    for n in &mesh.nodes {
        assert!(
            has_change(&read_events(&n.events_path), TARGET_STR, EventChange::Down),
            "n{} must record the down event",
            n.id
        );
    }

    mesh.kill_all();
}

// =====================================================================
// 2. Monotonicity: the subordinate is directly seeded at version 900;
//    an incoming version 5 — delivered DETERMINISTICALLY through the
//    real HTTP gossip handler, and then again by the natural loop
//    rounds of a parent stuck at v5 — is ignored. The version stays
//    900, the channel is unchanged, and the parent converges UP to 900
//    (never the other way around).
// =====================================================================
#[tokio::test]
async fn incoming_lower_channel_version_is_ignored() {
    let secret = "m42c-mono";

    // Harness-complete but quiet: target bound (never flipped), fake
    // ntfy live (nothing may ever reach it in this scenario).
    let flag = Arc::new(AtomicBool::new(true));
    let tl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    tokio::spawn(flippable_http(tl, flag));
    let (ntfy_port, sink) = spawn_fake_ntfy(Arc::new(AtomicBool::new(true))).await;

    let mut mesh = spawn_mesh("mono", secret, None, None).await;
    let obs = NodeClient::new(secret.into(), 99);
    wait_election(&mesh, &obs, &sink).await;

    // Direct writes into the live node states: the parent pretends to
    // be on version 5 (network topic), the subordinate already sits on
    // version 900 with its own channel.
    let v5 = ChannelState {
        version: 5,
        channel: Some(net_channel(ntfy_port, NET_TOPIC)),
    };
    let v900 = ChannelState {
        version: 900,
        channel: Some(net_channel(ntfy_port, LOCAL_TOPIC)),
    };
    *mesh.n1().state.channels.write().unwrap() = v5.clone();
    *mesh.n2().state.channels.write().unwrap() = v900.clone();

    // Deterministic delivery of v5 into the subordinate's REAL inbound
    // merge point (the handler gossip_round merges on the client side):
    // a crafted exchange through live HTTP + auth.
    let stale = GossipMessage {
        from: 1,
        revision: mesh.n1().state.cfg.read().unwrap().revision,
        nodes: Vec::new(),
        edges: Vec::new(),
        probes: Vec::new(),
        ssh: Vec::new(),
        seen: Vec::new(),
        units: Vec::new(),
        docker: Vec::new(),
        channels: Some(v5.clone()),
        release: None,
        relstat: None,
    };
    let reply = obs
        .gossip(&mesh.n2().addr, &stale)
        .await
        .expect("the exchange itself must succeed");
    assert_eq!(
        reply.channels,
        Some(v900.clone()),
        "the reply carries the subordinate's UNCHANGED v900 snapshot"
    );
    assert_eq!(
        mesh.n2().channels(),
        v900,
        "incoming v5 must be ignored: version stays 900, channel unchanged"
    );

    // Natural loop rounds: the parent (stuck at v5) keeps re-sending 5,
    // the subordinate keeps ignoring it, and the parent converges UP
    // to 900 through the same rounds — merges stay alive and healthy.
    poll_until(
        "the parent converged UP to the v900 state",
        || async {
            let c = mesh.n1().channels();
            c.version == 900 && topic_of(&c).as_deref() == Some(LOCAL_TOPIC)
        },
        || mesh_diag(&mesh, &obs, &sink),
    )
    .await;
    assert_eq!(
        mesh.n2().channels(),
        v900,
        "the subordinate never moved off v900"
    );
    assert!(
        snapshot(&sink).is_empty(),
        "version juggling alone must never push: {:?}",
        snapshot(&sink)
    );
    assert!(obs.health(&mesh.n1().addr).await.is_ok());
    assert!(obs.health(&mesh.n2().addr).await.is_ok());

    mesh.kill_all();
}

// =====================================================================
// 3. Local override: the subordinate carries a local [ntfy] section
//    (test-topic-2). With the network channel live and learned, its
//    confirmed down still pushes into topic-2 — while the parent, with
//    no local section, pushes the same incident into the NETWORK topic
//    (proof the network channel works and was overridden, not absent).
// =====================================================================
#[tokio::test]
async fn local_ntfy_section_on_subordinate_overrides_the_network_channel() {
    let secret = "m42c-override";

    let flag = Arc::new(AtomicBool::new(true));
    let tl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = tl.local_addr().unwrap().port();
    tokio::spawn(flippable_http(tl, flag.clone()));

    let (ntfy_port, sink) = spawn_fake_ntfy(Arc::new(AtomicBool::new(true))).await;

    let check = HttpCheckSpec {
        name: CHECK.into(),
        url: format!("http://127.0.0.1:{target_port}/health"),
        expect: Some(200),
        interval: Some(1),
        timeout: Some(1),
    };
    let mut mesh = spawn_mesh(
        "override",
        secret,
        Some(&check),
        Some(local_ntfy(ntfy_port, LOCAL_TOPIC)),
    )
    .await;
    let obs = NodeClient::new(secret.into(), 99);

    wait_baseline(&mesh, &obs, &sink).await;
    assert!(snapshot(&sink).is_empty());
    wait_election(&mesh, &obs, &sink).await;

    // Network channel first, and PROVE the subordinate learned it —
    // the override below must beat a live channel, not an empty one.
    obs.set_channel(&mesh.n1().addr, &net_channel(ntfy_port, NET_TOPIC))
        .await
        .expect("channel-set on the parent");
    poll_until(
        "the subordinate learned the NETWORK channel (before overriding it)",
        || async {
            let c = mesh.n2().channels();
            c.version >= 1 && topic_of(&c).as_deref() == Some(NET_TOPIC)
        },
        || mesh_diag(&mesh, &obs, &sink),
    )
    .await;

    flag.store(false, Ordering::Relaxed);
    poll_until(
        "both down pushes captured (one per node)",
        || async { snapshot(&sink).len() == 2 },
        || mesh_diag(&mesh, &obs, &sink),
    )
    .await;
    {
        let pushes = snapshot(&sink);
        let sub = pushes
            .iter()
            .find(|p| p.title.as_deref().is_some_and(|t| t.starts_with("echoeye n2:")))
            .expect("the subordinate pushed");
        assert_eq!(
            sub.path,
            format!("/{LOCAL_TOPIC}"),
            "local [ntfy] must beat the network channel: {sub:?}"
        );
        assert!(
            sub.title
                .as_deref()
                .is_some_and(|t| t.ends_with(&format!("— parent {PARENT_NAME}"))),
            "the override changes WHERE, not the parent hint: {:?}",
            sub.title
        );
        let par = pushes
            .iter()
            .find(|p| p.title.as_deref().is_some_and(|t| t.starts_with("echoeye n1:")))
            .expect("the parent pushed too");
        assert_eq!(
            par.path,
            format!("/{NET_TOPIC}"),
            "the parent (no local section) uses the live network topic: {par:?}"
        );
    }

    mesh.kill_all();
}

// =====================================================================
// 4. Legacy wire: a message WITHOUT the `channels` key — verified on
//    the serialized wire value, i.e. exactly what a pre-M4.4 binary
//    sends — merges as a no-op on BOTH nodes through the real HTTP
//    handler, the learned channel state survives, and natural gossip
//    rounds keep completing afterwards.
// =====================================================================
#[tokio::test]
async fn legacy_message_without_channels_field_keeps_gossip_alive() {
    let secret = "m42c-legacy";

    let flag = Arc::new(AtomicBool::new(true));
    let tl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    tokio::spawn(flippable_http(tl, flag));
    let (ntfy_port, sink) = spawn_fake_ntfy(Arc::new(AtomicBool::new(true))).await;

    let mut mesh = spawn_mesh("legacy", secret, None, None).await;
    let obs = NodeClient::new(secret.into(), 99);
    wait_election(&mesh, &obs, &sink).await;

    // A live channel state first, so the legacy message has something
    // that COULD be clobbered by a badly-defaulted None.
    obs.set_channel(&mesh.n1().addr, &net_channel(ntfy_port, NET_TOPIC))
        .await
        .expect("channel-set on the parent");
    poll_until(
        "both nodes know the v1 channel state",
        || async { mesh.n1().channels().version == 1 && mesh.n2().channels().version == 1 },
        || mesh_diag(&mesh, &obs, &sink),
    )
    .await;

    // Legacy wire form: take a REAL snapshot body and strip the channel
    // knowledge — serialization then omits the key entirely (the same
    // skip rule an old binary exercises by not knowing the field).
    let from_n1 = mesh.n1().state.snapshot_msg();
    let mut legacy_to_n1 = from_n1.clone();
    legacy_to_n1.from = 2; // pretends to be the peer's message
    legacy_to_n1.channels = None;
    let wire = serde_json::to_value(&legacy_to_n1).expect("serializes");
    assert!(
        wire.get("channels").is_none(),
        "the legacy wire form must not carry a channels key: {wire}"
    );
    let mut legacy_to_n2 = from_n1;
    legacy_to_n2.from = 1;
    legacy_to_n2.channels = None;
    let t_raw = unix_ms_now();

    // Deliver the legacy message to both nodes through the live
    // handler: exchange succeeds, replies are well-formed snapshots.
    for (node, legacy) in [(&mesh.nodes[0], &legacy_to_n1), (&mesh.nodes[1], &legacy_to_n2)] {
        let reply = obs
            .gossip(&node.addr, legacy)
            .await
            .expect("legacy-shaped gossip exchange must succeed");
        assert_eq!(reply.from, node.id, "the reply is the node's own snapshot");
        assert!(
            reply.channels.is_some(),
            "our snapshot still carries the channel state"
        );
    }

    // The channel state survived the legacy traffic untouched…
    assert_eq!(mesh.n1().channels().version, 1);
    assert_eq!(mesh.n2().channels().version, 1);
    assert_eq!(topic_of(&mesh.n1().channels()).as_deref(), Some(NET_TOPIC));
    assert_eq!(topic_of(&mesh.n2().channels()).as_deref(), Some(NET_TOPIC));

    // …and the natural loop keeps completing rounds after it (a fresh
    // evidence timestamp for the peer on n1, later than the raw send).
    poll_until(
        "natural gossip rounds still complete after legacy traffic",
        || async { seen_at(&obs, &mesh.n1().addr, 2).await > t_raw },
        || mesh_diag(&mesh, &obs, &sink),
    )
    .await;
    assert!(obs.health(&mesh.n2().addr).await.is_ok());

    mesh.kill_all();
}

// =====================================================================
// 5. Clear: DELETE /api/channel on the parent (v2, channel=None)
//    reaches both nodes; the recovery arc AND a fresh down arc keep
//    landing in events.jsonl on both nodes while NOT A SINGLE further
//    push leaves either of them (no local override anywhere).
// =====================================================================
#[tokio::test]
async fn channel_clear_on_parent_silences_the_whole_mesh() {
    let secret = "m42c-clear";

    let flag = Arc::new(AtomicBool::new(true));
    let tl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = tl.local_addr().unwrap().port();
    tokio::spawn(flippable_http(tl, flag.clone()));

    let (ntfy_port, sink) = spawn_fake_ntfy(Arc::new(AtomicBool::new(true))).await;

    let check = HttpCheckSpec {
        name: CHECK.into(),
        url: format!("http://127.0.0.1:{target_port}/health"),
        expect: Some(200),
        interval: Some(1),
        timeout: Some(1),
    };
    let mut mesh = spawn_mesh("clear", secret, Some(&check), None).await;
    let obs = NodeClient::new(secret.into(), 99);
    let e1 = mesh.n1().engine.clone().expect("n1 engine");
    let e2 = mesh.n2().engine.clone().expect("n2 engine");

    wait_baseline(&mesh, &obs, &sink).await;
    wait_election(&mesh, &obs, &sink).await;

    // v1 channel, learned by both, and one confirmed down arc: both
    // nodes push exactly once each into the network topic.
    obs.set_channel(&mesh.n1().addr, &net_channel(ntfy_port, NET_TOPIC))
        .await
        .expect("channel-set on the parent");
    poll_until(
        "the subordinate learned the channel",
        || async { mesh.n2().channels().version >= 1 },
        || mesh_diag(&mesh, &obs, &sink),
    )
    .await;
    flag.store(false, Ordering::Relaxed);
    poll_until(
        "pre-clear down arc: both nodes pushed",
        || async { snapshot(&sink).len() == 2 },
        || mesh_diag(&mesh, &obs, &sink),
    )
    .await;
    assert!(
        snapshot(&sink)
            .iter()
            .all(|p| p.path == format!("/{NET_TOPIC}")),
        "pre-clear pushes used the network topic"
    );

    // Clear on the parent: version 2, channel None, everywhere.
    let st = obs
        .clear_channel(&mesh.n1().addr)
        .await
        .expect("channel-clear on the parent must succeed");
    assert_eq!((st.version, st.channel.is_none()), (2, true));
    poll_until(
        "both nodes see the cleared state (v2, None)",
        || async {
            let a = mesh.n1().channels();
            let b = mesh.n2().channels();
            a.version == 2 && a.channel.is_none() && b.version == 2 && b.channel.is_none()
        },
        || mesh_diag(&mesh, &obs, &sink),
    )
    .await;

    // Recovery arc: events land on both nodes, no recovered push goes out.
    flag.store(true, Ordering::Relaxed);
    poll_until(
        "both nodes confirmed recovery (in events, not pushes)",
        || async {
            has_change(&read_events(&mesh.n1().events_path), TARGET_STR, EventChange::Recovered)
                && has_change(
                    &read_events(&mesh.n2().events_path),
                    TARGET_STR,
                    EventChange::Recovered,
                )
        },
        || mesh_diag(&mesh, &obs, &sink),
    )
    .await;
    assert_eq!(
        snapshot(&sink).len(),
        2,
        "clear must silence the recovered direction too: {:?}",
        snapshot(&sink)
    );

    // A fresh down arc: threshold fails pile up again, second down
    // event per node, still zero new pushes. The fail counters prove
    // the engines are really probing again — the events are not a
    // frozen loop's leftovers.
    flag.store(false, Ordering::Relaxed);
    poll_until(
        "both nodes confirmed a second down (events keep working)",
        || async {
            let downs = |n: &Node| {
                read_events(&n.events_path)
                    .iter()
                    .filter(|e| e.target == TARGET_STR && e.change == EventChange::Down)
                    .count() >= 2
            };
            downs(mesh.n1())
                && downs(mesh.n2())
                && consec_fails(&e1, CHECK).await >= 1
                && consec_fails(&e2, CHECK).await >= 1
        },
        || mesh_diag(&mesh, &obs, &sink),
    )
    .await;
    let pushes = snapshot(&sink);
    assert_eq!(
        pushes.len(),
        2,
        "after clear neither node may ever push again (no local override): {pushes:?}"
    );

    mesh.kill_all();
}
