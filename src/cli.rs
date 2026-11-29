//! Subcommand implementations (init / run / keygen / status).

use crate::config::NetworkConfig;
use crate::crypto;
use crate::transport::{self, GossipMessage, NodeClient};
use crate::routing;
use anyhow::{Context, Result};
use std::path::Path;
use std::sync::Arc;

pub fn init(dir: &str) -> Result<()> {
    let dir_path = Path::new(dir);
    std::fs::create_dir_all(dir_path).with_context(|| format!("cannot create {dir}"))?;

    let keys = crypto::KeyPair::generate();
    std::fs::write(dir_path.join("node.key"), &keys.secret_hex)?;
    std::fs::write(dir_path.join("node.pub"), &keys.public_hex)?;
    // M2.6: OpenSSH-format public half of the same key — paste into the
    // peer user's authorized_keys for the SSH fallback tunnel (and M5.1 deploy).
    let openssh = crate::tunnel::openssh_public_line(&keys.public_hex)
        .context("cannot derive openssh public line")?;
    std::fs::write(dir_path.join("node.pub.openssh"), &openssh)?;

    let network_secret = crypto::random_hex(32);
    let cfg = NetworkConfig::bootstrap(network_secret, "node-1".to_string());
    cfg.save(&dir_path.join("network.toml"))?;

    std::fs::create_dir_all(dir_path.join("logs"))?;

    println!("initialized node in {dir}");
    println!("node public key: {}", keys.public_hex);
    println!("authorized_keys line: {openssh}");
    println!("listen port: {}", cfg.net.listen_port);
    Ok(())
}

pub async fn run(dir: &str) -> Result<()> {
    // Stage 10c: the stand's `before-main` insert (DECISIONS §11) — a
    // panic before anything of the daemon starts; the launcher guard
    // counts the restarts. A no-op in every build without the insert.
    crate::testfail::before_main();
    let dir_path = Path::new(dir);
    let cfg = NetworkConfig::load(&dir_path.join("network.toml"))
        .with_context(|| format!("network.toml not found in {dir}; run `echoeye init` first"))?;

    let _ = crate::logging::init(&dir_path.join("logs"));
    tracing::info!(
        revision = cfg.revision,
        content_hash = %cfg.content_hash,
        self_name = %cfg.self_name,
        "starting echoeye"
    );

    let state = Arc::new(transport::NodeState::with_persist(
        cfg.clone(),
        dir_path.join("network.toml"),
    ));

    // M3.7: attach the append-only event history BEFORE any monitor loop
    // starts (gossip liveness, check engine, ssh matrix and units all
    // observe into the same recorder) — logs/events.jsonl, rotated at
    // 10 MiB. Until here the recorder is pure memory, which is exactly
    // what direct NodeState users (tests) get.
    state.enable_events_log(dir_path.join("logs").join("events.jsonl"));
    tracing::info!(
        flap_fail_threshold = cfg.net.flap_fail_threshold,
        "event recorder armed (logs/events.jsonl)"
    );

    // M4.4: cold-start channel state from the channel.json cache next
    // to network.toml. The whole mesh may reboot (parent included) —
    // the network channel is runtime-only in memory, without the cache
    // it would be lost forever. Loaded BEFORE the forwarder is wired
    // and before any gossip round, so the first events already resolve
    // against the last known channel; gossip re-delivers and advances
    // from here (strictly-greater merge keeps caches converging).
    {
        let cached = crate::channels::load_cache(dir_path);
        if cached.version > 0 {
            tracing::info!(
                version = cached.version,
                channel = %cached.summary(),
                "channel cache loaded"
            );
            *state.channels.write().unwrap() = cached;
        }
    }
    // Stage 3: cold-start release announce from the release.json cache in
    // the same dir. The cache holds the SIGNED envelope and is re-verified
    // against the baked key on load — a build without the key (dev) or a
    // tampered file loads nothing (fail-closed); gossip re-delivers later.
    {
        let pubkey = *state.release_pubkey.read().unwrap();
        if let Some(ann) = crate::release::load_release_cache(dir_path, pubkey.as_ref()) {
            // Second verify only for the log line — cheap (one ed25519
            // check); load_release_cache already verified these exact bytes.
            if let Ok(m) = crate::release::verify_manifest(&ann.payload, &ann.sig, pubkey.as_ref()) {
                tracing::info!(
                    version = %m.version,
                    key_id = %m.key_id,
                    "release cache loaded"
                );
            }
            *state.release.write().unwrap() = Some(ann);
        }
    }

    // M4.1-b/M4.4: the push forwarder. ALWAYS wired now — the
    // effective channel resolves per event (local [ntfy] > network
    // channel > off), so a node without [ntfy] starts pushing the
    // moment gossip delivers the network channel. Wire it BEFORE any
    // monitor loop starts: the tap is an unbounded channel, so
    // confirmed transitions observed during startup queue up and are
    // pushed as soon as the forwarder task gets scheduled — nothing
    // is lost.
    wire_ntfy(&state, &cfg);

    // M2.6: SSH fallback transport — one TunnelManager from our node key,
    // enabled when node.key exists and parses. TOFU pins go next to it.
    let key_path = dir_path.join("node.key");
    if key_path.exists() {
        match std::fs::read_to_string(&key_path)
            .map_err(|e| anyhow::anyhow!("cannot read node.key: {e}"))
            .and_then(|seed| {
                crate::tunnel::TunnelManager::new(
                    seed.trim(),
                    dir_path.join("ssh_known_hosts"),
                )
            }) {
            Ok(tm) => {
                *state.tunnels.lock().await = Some(tm);
                tracing::info!("ssh tunnel manager ready (fallback transport)");
            }
            Err(e) => tracing::warn!(error = %e, "node.key unusable; ssh fallback disabled"),
        }
    }

    // gossip loop: every interval, push our snapshot to all reachable peers,
    // merge their replies, record RTT latencies; deterministic parent
    // election runs after each round (M2.7: the loop lives in
    // transport::spawn_gossip_loop so integration tests drive the same code)
    transport::spawn_gossip_loop(state.clone());

    // M3.1 wiring: scheduled HTTP checks from [[checks]] config.
    // M3.3: EVERY node runs all configured checks locally (config is
    // replicated); finished records feed the gossip-shared probe table.
    // M6-c: the spawn lives in restart_check_engine() so the web UI's
    // check CRUD (PUT/DELETE /api/ui/checks) can redo it on the edited
    // spec set without a daemon restart.
    restart_check_engine(&state);

    // M3.2: directed SSH-availability matrix. Every node probes the
    // sshd of every other configured node (TCP + banner, cheap budgets)
    // and shares the rows via gossip; 0 disables the loop. Runtime data
    // only — no persistence, no hash impact.
    crate::sshmatrix::spawn_ssh_matrix_loop(state.clone());

    // M3.5: local docker container monitoring over /var/run/docker.sock.
    // Every node polls its OWN daemon and shares the snapshot via gossip;
    // 0 disables the loop. A host without the socket stays quiet.
    // Runtime data only — no persistence, no hash impact.
    crate::docker::spawn_docker_loop(state.clone());

    // M3.6: periodic systemd unit liveness (`units = [...]` config).
    // Results land in the shared state and ride along with /api/state;
    // runtime data only — no gossip merge, no persistence, no hash impact.
    // M3.7: observations also feed the event recorder (target
    // "unit:<name>") — the pre-M3.7 unconditional "inactive units" warn
    // every 30s is replaced by one down event per unit (warn, written by
    // the recorder) and one recovered (info) when it comes back.
    if !cfg.units.is_empty() {
        let st = state.clone();
        let names = cfg.units.clone();
        tracing::info!(count = names.len(), "unit monitor starting");
        tokio::spawn(async move {
            loop {
                let snapshot = crate::selfstats::collect_units(&names).await;
                let now_ms = crate::checks::chrono_pseudo::Ts::now().unix_ms();
                {
                    let mut recorder = st.events.lock().unwrap();
                    for u in &snapshot {
                        let target = format!("unit:{}", u.name);
                        recorder.observe(&target, u.active, now_ms, None);
                    }
                }
                st.set_units(snapshot);
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            }
        });
    }

    // M6: web UI on its own listener ([webui] listen, default loopback
    // 127.0.0.1:8686) — cookie-session login + embedded assets, see
    // webui.rs. The /ui routes are ALSO merged into the mesh router
    // (transport::router), so a browser bounced to the parent by the "/"
    // compass finds the login page there as well. A bind failure (port
    // busy) only warns: monitoring outranks the dashboard.
    {
        let listen = cfg.webui_listen().to_string();
        // The /ui routes live on the mesh listener (0.0.0.0:<listen_port>)
        // anyway, so a dedicated listener on the SAME port can only lose
        // the bind (a wildcard listener blocks a second bind on that port
        // even for loopback — EADDRINUSE). Skip it up front instead of
        // logging a misleading "listener stopped" on every start.
        let ui_port = listen.rsplit(':').next().and_then(|p| p.parse::<u16>().ok());
        if ui_port == Some(cfg.net.listen_port) {
            tracing::info!(
                %listen,
                "webui: dedicated listener skipped (same port as the mesh; /ui is served on the mesh listener)"
            );
        } else {
            let st = state.clone();
            tokio::spawn(async move {
                if let Err(e) = crate::webui::serve(st, &listen).await {
                    tracing::warn!(error = %e, "webui listener stopped");
                }
            });
        }
    }

    // Stage 7a: local update settings from `<dir>/update.toml`, read
    // before anything update-related runs. No file → defaults (`manual`
    // — nothing starts on its own). A malformed file is the same defaults
    // plus a warning: the node stays in `manual`, it never guesses a
    // policy from the fields that happened to parse.
    {
        let loaded = crate::release::load_update_config(dir_path);
        if let Some(problem) = &loaded.problem {
            tracing::warn!(%problem, "update.toml unusable: using defaults (mode manual)");
        }
        tracing::info!(
            mode = ?loaded.config.mode,
            pin = ?loaded.config.pin,
            wave = loaded.config.wave,
            health_secs = crate::release::gate_window_secs(&loaded.config),
            "update settings loaded"
        );
        state.set_update_config(loaded.config);
    }

    // Binary releases (stage 6b-2): the start half of the update state
    // machine — read the markers, feed `Started`, save the state — and,
    // when THIS process is the candidate (state `Pending` under its own
    // live marker), the health gate. A broken `update-state.json` must not
    // take the monitoring down: the error is logged and the daemon runs on
    // without the gate. The gate task is spawned before `serve` on
    // purpose: its first polls fail until the listener is up, which is one
    // of the items it waits for; the gossip item counts rounds since the
    // base read right here.
    let restart_env = crate::release::RestartEnv::from_env();
    match crate::release::start_update(dir_path, &restart_env).await {
        Ok(start) if !start.candidate => {
            tracing::info!(
                state = start.state.state.as_str(),
                "update: start processed"
            );
        }
        Ok(start) => match start.state.pending.as_ref().map(|p| p.version.clone()) {
            None => {
                tracing::error!("update: state Pending without a version, health gate skipped");
            }
            Some(pending) => {
                let gossip: Option<crate::release::GossipProbe> =
                    if transport::has_dialable_peers(&cfg) {
                        let counter = state.clone();
                        let base = counter
                            .gossip_ok_rounds
                            .load(std::sync::atomic::Ordering::Relaxed);
                        let probe: crate::release::GossipProbe = Arc::new(move || {
                            counter
                                .gossip_ok_rounds
                                .load(std::sync::atomic::Ordering::Relaxed)
                                > base
                        });
                        Some(probe)
                    } else {
                        None
                    };
                // Stage 7a: the gate window comes from update.toml (never
                // shorter than the alive item), not from the constant.
                let opts = crate::release::GateOptions {
                    gossip,
                    health_secs: crate::release::gate_window_secs(&state.update_config()),
                    ..crate::release::GateOptions::new(format!("127.0.0.1:{}", cfg.net.listen_port))
                };
                let client = NodeClient::new(
                    Arc::from(cfg.auth.network_secret.as_str()),
                    cfg.self_id,
                );
                let started_at = std::time::Instant::now();
                let dir_owned = dir_path.to_path_buf();
                let env_owned = restart_env.clone();
                // Stage 8b: the gate's verdict is a release event (DECISIONS
                // §8), written by the verdict — whatever comes next.
                let events = state.events.clone();
                tokio::spawn(async move {
                    let verdict = crate::release::run_health_gate(
                        &client,
                        &opts,
                        &pending,
                        started_at,
                    )
                    .await;
                    if verdict.passed {
                        tracing::info!(
                            version = %pending,
                            elapsed_secs = started_at.elapsed().as_secs(),
                            "update: health gate passed"
                        );
                    } else {
                        tracing::warn!(
                            version = %pending,
                            reason = %verdict.reason,
                            "update: health gate failed"
                        );
                    }
                    // Stage 8b: by the VERDICT, not by the outcome of
                    // finishing the gate; the guard dies before any await.
                    {
                        let mut rec = events.lock().unwrap();
                        crate::release::record_gate_verdict(
                            &mut rec,
                            &pending,
                            verdict.passed,
                            &verdict.reason,
                            crate::checks::chrono_pseudo::Ts::now().unix_ms(),
                        );
                    }
                    let outcome = crate::release::finish_gate_now(
                        &dir_owned,
                        &start.state,
                        verdict,
                        &env_owned,
                    )
                    .await;
                    match outcome {
                        Ok(crate::release::GateOutcome::Healthy) => {
                            tracing::info!(version = %pending, "update: candidate is healthy");
                        }
                        Ok(crate::release::GateOutcome::RolledBack {
                            action: crate::release::RestartAction::Requested { unit },
                        }) => {
                            if let Err(e) = crate::release::restart_unit(&unit).await {
                                tracing::error!(
                                    unit = %unit,
                                    error = %format!("{e:#}"),
                                    "update: unit restart failed, running on until the next restart"
                                );
                            }
                        }
                        Ok(crate::release::GateOutcome::RolledBack {
                            action: crate::release::RestartAction::Manual { command },
                        }) => {
                            tracing::error!(
                                command = %command,
                                "update: rolled back to previous, exiting with code 1"
                            );
                            std::process::exit(1);
                        }
                        Err(e) => {
                            tracing::error!(
                                error = %format!("{e:#}"),
                                "update: finishing the health gate failed"
                            );
                        }
                    }
                });
            }
        },
        Err(e) => {
            tracing::error!(
                error = %format!("{e:#}"),
                "update: start failed, running without the health gate"
            );
        }
    }

    // Binary releases (stage 7b-1): the update loop — a `Tick` every 15 s,
    // the facts and the wave gate, the download up to `staged`. Spawned
    // AFTER the start half on purpose: its first tick must read the state
    // `start_update` has just written. The neighbours' `relstat` come from
    // the gossip table `relstat` (stage 8a).
    let table = state.clone();
    let peers: crate::release::PeerSource = Arc::new(move || {
        let now_ms = crate::checks::chrono_pseudo::Ts::now().unix_ms();
        table.peer_relstats(now_ms)
    });
    crate::release::spawn_update_loop(state.clone(), crate::release::UpdateLoopOptions::new(peers));

    transport::serve(state, &cfg.net.listen_host, cfg.net.listen_port).await
}

// ---------- M6-c: check-engine restart handle ----------

/// Shutdown handle of the currently running check engine. The daemon
/// spawns the engine once at boot ([`run`]); the web UI's check CRUD
/// (PUT/DELETE `/api/ui/checks`, webui.rs) edits the LOCAL `[[checks]]`
/// table and then calls [`restart_check_engine`] to make the edit live
/// without a process restart. std Mutex on purpose: held only for the
/// quick sender swap, never across an await.
///
/// The static holds the live sender forever — the M3.1 note applies:
/// dropping it would make every engine task's `changed()` select
/// resolve immediately (busy-loop instead of shutdown). NB: the handle
/// is process-global, so one process runs one engine at a time — true
/// for the daemon; tests that exercise real engines keep to one at a
/// time (the webui tests going through the check CRUD queue on a
/// shared test lock, see `ENGINE_TESTS` in webui.rs).
static CHECK_ENGINE_SHUTDOWN: std::sync::Mutex<Option<tokio::sync::watch::Sender<bool>>> =
    std::sync::Mutex::new(None);

/// (Re)spawn the local check engine from the CURRENT config view: any
/// previously running engine is signalled to stop first (its tasks
/// break out of the select loop; a probe already in flight may still
/// record one last result), then a fresh engine starts on the current
/// `[[checks]]` specs. No checks configured = the old engine stops and
/// none starts — exactly what a daemon restart would do. Specs, flap
/// threshold and self id are read live from `state`, so callers never
/// race a stale copy.
///
/// The wiring (probe sink into the gossip-shared table + event
/// recorder for the flap automaton) is byte-for-byte the M3.1/M3.7
/// boot wiring — `run` delegates its initial spawn here too.
pub fn restart_check_engine(state: &std::sync::Arc<transport::NodeState>) {
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let previous = {
        let mut handle = CHECK_ENGINE_SHUTDOWN.lock().unwrap();
        handle.replace(shutdown_tx)
    };
    if let Some(old) = previous {
        // send(true) breaks the old tasks' selects; the dropped sender
        // afterwards is harmless — the value stays true, so a task that
        // missed the notification breaks on its next `changed()` Err.
        let _ = old.send(true);
    }

    let (specs, flap_fail_threshold, self_id) = {
        let g = state.cfg.read().unwrap();
        (g.checks.clone(), g.net.flap_fail_threshold, g.self_id)
    };
    if specs.is_empty() {
        tracing::info!("check engine: no [[checks]] configured, engine stopped");
        return;
    }
    tracing::info!(count = specs.len(), "check engine (re)starting");

    let sink_state = state.clone();
    // M3.7: recorder attached — probe outcomes feed the flap automaton,
    // transitions become events (threshold comes from
    // net.flap_fail_threshold via the recorder; the engine's own
    // flap_threshold arg is the legacy no-recorder path only).
    let engine = crate::checks::Engine::new(10, flap_fail_threshold)
        .with_events(state.events.clone())
        .with_sink(std::sync::Arc::new(move |rec: &crate::checks::CheckRecord| {
            sink_state.record_own_probe(crate::checks::SiteProbe {
                check_id: rec.check.clone(),
                node_id: self_id,
                measured_at: rec.at,
                outcome: rec.outcome.clone(),
                status: rec.status,
                ip: rec.ip.clone(),
            });
        }));
    let engine = std::sync::Arc::new(engine);

    tokio::spawn(async move {
        engine.run(specs, shutdown_rx).await;
    });
}

/// M4.4: wire the ALWAYS-ON push forwarder to the event recorder's
/// fan-out. Returns the forwarder handle (`Some` unconditionally now).
///
/// The effective channel is resolved PER EVENT from the live node
/// state — local `[ntfy]` section (per-node override) > the network
/// channel delivered by gossip > nothing (legacy silent path: the
/// event is consumed and dropped with a debug line, it is already
/// durable in events.jsonl). This is why the subscription no longer
/// depends on `[ntfy]`: a node without a local section may receive
/// the network channel at any gossip round, and the very next
/// confirmed transition pushes through it — no restart, no rewiring
/// (PLAN M4.2-b "forwarder без рестарта").
///
/// The push title carries the current parent's name as a routing hint
/// (`— parent <name>`) whenever the parent is a node OTHER than this
/// one (see `ntfy::title_for`).
///
/// Called by `run` right after the event log is armed and before any
/// monitor loop, so no confirmed transition can slip past the tap. The
/// returned handle is deliberately dropped by the caller: the forwarder
/// lives for the daemon's lifetime and ends when the recorder (holding
/// the sending side) is dropped at shutdown.
pub fn wire_ntfy(
    state: &Arc<transport::NodeState>,
    cfg: &NetworkConfig,
) -> Option<tokio::task::JoinHandle<()>> {
    // Same lock discipline as every observer of the recorder: a short
    // std-mutex scope with no await inside (subscribe is synchronous).
    let mut rx = state.events.lock().unwrap().subscribe();
    let local = cfg.ntfy.clone();
    let local_for_log = local.clone();
    let self_name = cfg.self_name.clone();
    let self_id = cfg.self_id;
    let st = state.clone();
    let handle = tokio::spawn(async move {
        let http = crate::ntfy::client();
        while let Some(ev) = rx.recv().await {
            // Per-event resolution. All locks are read-locks taken and
            // dropped inside this sync block — nothing held across the
            // send await.
            let (params, parent_name) = {
                let net = st.channels.read().unwrap().clone();
                let Some(params) = crate::channels::resolve(local.as_ref(), &net) else {
                    tracing::debug!(
                        target = %ev.target,
                        "no push channel (no local [ntfy], network channel off) — event stays in events.jsonl"
                    );
                    continue;
                };
                // Parent routing hint: only when the parent is another
                // node (own pushes never self-reference).
                let parent = *st.parent.read().unwrap();
                let parent_name = parent.filter(|p| *p != self_id).and_then(|pid| {
                    st.cfg
                        .read()
                        .unwrap()
                        .nodes
                        .iter()
                        .find(|n| n.id == pid)
                        .map(|n| n.name.clone())
                });
                (params, parent_name)
            };
            let priority = match ev.change {
                crate::events::EventChange::Down => params.priority_down,
                crate::events::EventChange::Recovered => params.priority_recovered,
            };
            let res = crate::ntfy::send(
                &http,
                &params.url,
                &params.topic,
                priority,
                &crate::ntfy::title_for(&ev, &self_name, parent_name.as_deref()),
                &crate::ntfy::body_for(&ev),
                crate::ntfy::tags_for(&ev),
            )
            .await;
            if let Err(e) = res {
                tracing::warn!(
                    target = %ev.target,
                    error = %e,
                    "ntfy push failed (event is already recorded in events.jsonl)"
                );
            }
        }
    });
    if let Some(ncfg) = &local_for_log {
        // The topic doubles as a push credential — never log it verbatim.
        tracing::info!(
            url = %ncfg.url,
            topic = %mask_topic(&ncfg.topic),
            "ntfy alerts enabled (local [ntfy] overrides the network channel)"
        );
    } else {
        tracing::info!(
            "push forwarder armed without local [ntfy]: waiting for the network channel via gossip"
        );
    }
    Some(handle)
}

/// M4.1-b/M4.4: `echoeye ntfy-test <dir>` — push one test notification
/// through the effective channel so the operator can verify the phone
/// side without waiting for an incident. Reads files directly, no
/// running daemon is required (or contacted): the local `[ntfy]`
/// section wins, else the network channel from the `channel.json`
/// cache (a child node without `[ntfy]` still gets a working check —
/// the cache is refreshed by the daemon on every version advance).
/// Exit code: 0 on a confirmed 2xx delivery, non-zero otherwise (the
/// anyhow Err propagates out of main).
pub async fn ntfy_test(dir: &str) -> Result<()> {
    let dir_path = Path::new(dir);
    let cfg = NetworkConfig::load(&dir_path.join("network.toml"))
        .with_context(|| format!("network.toml not found in {dir}; run `echoeye init` first"))?;
    // Same resolution rule as the live forwarder: local [ntfy] >
    // network channel (cache) > nothing. File-based twin of
    // channels::resolve, so no daemon is needed.
    let (ncfg, source) = match cfg.ntfy.clone() {
        Some(local) => (local, "[ntfy] section"),
        None => {
            let net = crate::channels::load_cache(dir_path);
            let resolved = crate::channels::resolve(None, &net).ok_or_else(|| {
                anyhow::anyhow!(
                    "no [ntfy] section and no network channel in {dir} — \
                     add an [ntfy] section or run `echoeye channel-set` on the parent node"
                )
            })?;
            (resolved, "network channel (channel.json cache)")
        }
    };
    let now = crate::checks::chrono_pseudo::Ts::now();
    let title = format!("echoeye test from {}", cfg.self_name);
    let body = format!(
        "channel check from node {} at unix {} ms",
        cfg.self_name,
        now.unix_ms()
    );
    // Recovery priority (default 3): a channel check must not blare like
    // a confirmed-down siren — high priority stays reserved for real
    // incidents.
    crate::ntfy::send(
        &crate::ntfy::client(),
        &ncfg.url,
        &ncfg.topic,
        ncfg.priority_recovered,
        &title,
        &body,
        &[],
    )
    .await
    .with_context(|| "ntfy test push failed")?;
    println!(
        "sent to {}/{} via {source} — check your phone",
        ncfg.url,
        mask_topic(&ncfg.topic)
    );
    Ok(())
}

/// The ntfy topic doubles as an access credential (anyone who knows it
/// can publish and subscribe): show at most its first 3 chars in logs
/// and CLI output, ellipsis for anything longer.
fn mask_topic(topic: &str) -> String {
    let mut head: String = topic.chars().take(3).collect();
    if topic.chars().count() > 3 {
        head.push('…');
    }
    head
}

/// M4.4: `echoeye channel-set <dir> --url U --topic T` — install the
/// mesh-wide delivery channel by talking to the daemon at
/// 127.0.0.1:<listen_port> (network.toml supplies the secret). The
/// call must land on the PARENT node's daemon (it is the source of
/// truth and the only node allowed to bump the version); a non-parent
/// answers 409 and the CLI surfaces that text. Priorities default to
/// the M4.1 values (4 down / 3 recovered). Output masks the topic.
pub async fn channel_set(
    dir: &str,
    url: &str,
    topic: &str,
    priority_down: Option<u8>,
    priority_recovered: Option<u8>,
) -> Result<()> {
    let cfg = load_cfg_for_api(dir)?;
    let client = NodeClient::new(cfg.auth.network_secret.as_str().into(), cfg.self_id);
    let channel = crate::channels::DeliveryChannel::Ntfy {
        url: url.to_string(),
        topic: topic.to_string(),
        priority_down: priority_down.unwrap_or(crate::ntfy::DEFAULT_PRIORITY_DOWN),
        priority_recovered: priority_recovered.unwrap_or(crate::ntfy::DEFAULT_PRIORITY_RECOVERED),
    };
    let st = client
        .set_channel(&api_addr(&cfg), &channel)
        .await
        .context("channel-set rejected — run it on the parent node with its daemon running")?;
    println!("channel set: {} (version {})", st.summary(), st.version);
    println!("gossip spreads it to every node within one round — no restarts needed");
    Ok(())
}

/// M4.4: `echoeye channel-clear <dir>` — alerts off for the whole mesh
/// (sets `channel: None` at the next version through the parent's
/// daemon; nodes with a local `[ntfy]` override keep pushing by design).
pub async fn channel_clear(dir: &str) -> Result<()> {
    let cfg = load_cfg_for_api(dir)?;
    let client = NodeClient::new(cfg.auth.network_secret.as_str().into(), cfg.self_id);
    let st = client
        .clear_channel(&api_addr(&cfg))
        .await
        .context("channel-clear rejected — run it on the parent node with its daemon running")?;
    println!("channel cleared (version {})", st.version);
    Ok(())
}

/// Shared loader for the API-talking subcommands: config from <dir>,
/// with the same "run init first" hint as every other file-reading
/// command.
fn load_cfg_for_api(dir: &str) -> Result<NetworkConfig> {
    let dir_path = Path::new(dir);
    NetworkConfig::load(&dir_path.join("network.toml"))
        .with_context(|| format!("network.toml not found in {dir}; run `echoeye init` first"))
}

/// Where the API-talking subcommands send requests: the daemon on this
/// very host (channel management is a parent-node operation).
fn api_addr(cfg: &NetworkConfig) -> String {
    format!("127.0.0.1:{}", cfg.net.listen_port)
}

pub fn keygen() -> Result<()> {
    let kp = crypto::KeyPair::generate();
    println!("secret: {}", kp.secret_hex);
    println!("public: {}", kp.public_hex);
    match crate::tunnel::openssh_public_line(&kp.public_hex) {
        Ok(line) => println!("authorized_keys line: {line}"),
        Err(e) => println!("authorized_keys line: (unavailable: {e})"),
    }
    Ok(())
}

/// M4.4: the status line for an offline daemon — honest unknown, the
/// elector's view lives only in the running daemon's memory.
const PARENT_LINE_OFFLINE: &str = "parent: (unknown — daemon offline)";

/// M4.4: render the parent line from a live `/api/health` reply
/// (`parent {id, name}` — name may be null when the parent id is not
/// in this node's node table yet).
fn parent_line_from_health(h: &serde_json::Value) -> String {
    let parent = match h.get("parent") {
        Some(p) if !p.is_null() => p,
        _ => return "parent: (not elected yet)".to_string(),
    };
    let id = parent.get("id").and_then(|v| v.as_u64());
    match (parent.get("name").and_then(|v| v.as_str()), id) {
        (Some(name), Some(id)) => format!("parent: {name} (id {id})"),
        (Some(name), None) => format!("parent: {name}"),
        (None, Some(id)) => format!("parent: (unnamed node id {id})"),
        (None, None) => "parent: (not elected yet)".to_string(),
    }
}

pub async fn status(dir: &str) -> Result<()> {
    let dir_path = Path::new(dir);
    let cfg = NetworkConfig::load(&dir_path.join("network.toml"))
        .with_context(|| format!("network.toml not found in {dir}"))?;

    let client = NodeClient::new(cfg.auth.network_secret.as_str().into(), cfg.self_id);
    let addr = format!("127.0.0.1:{}", cfg.net.listen_port);

    let (msg, live) = match client.state(&addr).await {
        Ok(m) => (m, true),
        Err(_) => (
            GossipMessage {
                from: cfg.self_id,
                revision: cfg.revision,
                nodes: cfg.nodes.clone(),
                edges: cfg.edges.clone(),
                probes: Vec::new(),
                ssh: Vec::new(),
                seen: Vec::new(),
                units: Vec::new(),
                docker: Vec::new(),
                channels: None,
                release: None,
                relstat: None,
            },
            false,
        ),
    };

    println!("node: {} (id {})", cfg.self_name, cfg.self_id);
    println!("revision {}  hash {}", msg.revision, cfg.content_hash);
    // M2.6: show the same-key authorized_keys line for convenience
    let pub_path = dir_path.join("node.pub");
    if pub_path.exists() {
        if let Ok(hex) = std::fs::read_to_string(&pub_path) {
            if let Ok(line) = crate::tunnel::openssh_public_line(hex.trim()) {
                println!("authorized_keys line: {line}");
            }
        }
    }
    if live {
        println!("source: live daemon at {addr}");
    } else {
        println!("source: local network.toml (daemon not reachable at {addr})");
    }
    // M4.4: who is the parent right now — where the coordinator (and
    // its future web UI) lives, reachable through the tunnel. Live
    // daemon -> /api/health (the elector's current view, no wire
    // change: parent {id,name} was already there); offline -> an
    // honest unknown, never a stale guess.
    let parent_line = match client.health(&addr).await {
        Ok(h) => parent_line_from_health(&h),
        Err(_) => PARENT_LINE_OFFLINE.to_string(),
    };
    println!("{parent_line}");
    println!();
    println!("nodes:");
    for n in &msg.nodes {
        let naddr = n
            .address
            .clone()
            .or_else(|| {
                n.ssh.as_ref().map(|s| {
                    // M2.8 jump entries append the forward target so the
                    // operator sees the hop: ssh user@jumper -> target
                    let jump = match (&s.forward_host, s.forward_port) {
                        (Some(fh), Some(fp)) => format!(" -> {fh}:{fp}"),
                        (Some(fh), None) => format!(" -> {fh}"),
                        _ => String::new(),
                    };
                    format!("ssh {}:{}@{}{jump}", s.user, s.host, s.port)
                })
            })
            .unwrap_or_else(|| "-".into());
        println!("  {}  {}  {}", n.id, n.name, naddr);
    }
    if msg.edges.is_empty() {
        println!("edges: (none yet)");
    } else {
        println!("edges:");
        for e in &msg.edges {
            match e.latency_ms {
                Some(ms) => println!("  {} - {}  {} ms", e.a, e.b, ms),
                None => println!("  {} - {}  ?", e.a, e.b),
            }
        }
    }
    println!();
    // M3.4: self observation (local /proc + statvfs, not part of gossip)
    match crate::selfstats::SelfStats::collect() {
        Ok(s) => {
            println!("self: (collected_at unix {})", s.collected_at);
            println!("  ram   used {:>5.1}%  ({:.1} GiB available / {:.1} GiB total)",
                s.mem.used_pct,
                s.mem.available_kb as f64 / 1024.0 / 1024.0,
                s.mem.total_kb as f64 / 1024.0 / 1024.0);
            println!("  load  {:.2} {:.2} {:.2}  (procs {}/{})",
                s.load.one, s.load.five, s.load.fifteen, s.load.running, s.load.total_procs);
            println!("  disk  used {:>5.1}%  ({:.1} GiB free / {:.1} GiB total)",
                s.disk.used_pct,
                s.disk.free_bytes as f64 / 1024.0 / 1024.0 / 1024.0,
                s.disk.total_bytes as f64 / 1024.0 / 1024.0 / 1024.0);
        }
        Err(e) => println!("self: (unavailable: {e})"),
    }
    // M3.6: systemd unit liveness. Live daemon -> straight from its
    // /api/state reply (the monitor loop keeps it fresh); offline or a
    // daemon that has not collected yet -> probe locally right now.
    if !cfg.units.is_empty() {
        let units = if live && !msg.units.is_empty() {
            msg.units.clone()
        } else {
            crate::selfstats::collect_units(&cfg.units).await
        };
        let rendered: Vec<String> = units
            .iter()
            .map(|u| format!("{} {}", u.name, if u.active { "active" } else { "dead" }))
            .collect();
        println!("  units {}", rendered.join(", "));
    }
    println!();
    let table = routing::RoutingTable::build(cfg.self_id, &msg.nodes, &msg.edges);
    let routes: Vec<&u32> = table.all().keys().collect();
    if routes.is_empty() {
        println!("routes: (no peers reachable yet)");
    } else {
        println!("routes:");
        let mut targets: Vec<_> = table.all().keys().copied().collect();
        targets.sort();
        for t in targets {
            let r = table.route(t).unwrap();
            let path: Vec<String> = r.path.iter().map(|x| x.to_string()).collect();
            println!("  → {}  via {}  {} ms  [{}]", t, r.next_hop, r.cost_ms, path.join("→"));
        }
    }
    println!();
    // M3.3: consolidated site report from the gossip-shared probe table
    println!("sites:");
    if cfg.checks.is_empty() {
        println!("  (none configured)");
    } else {
        let mut probes: crate::sitereport::ProbeTable = crate::sitereport::ProbeTable::new();
        for p in &msg.probes {
            probes.insert((p.check_id.clone(), p.node_id), p.clone());
        }
        let lines = crate::sitereport::report_now(&cfg.checks, &msg.nodes, &probes);
        for l in lines {
            println!("{l}");
        }
        if !live {
            println!("  (daemon offline — no probe data can flow)");
        }
    }
    println!();
    // M3.2: directed SSH-availability matrix, one line per (from -> to)
    let mut matrix: crate::sshmatrix::SshMatrix = crate::sshmatrix::SshMatrix::new();
    for p in &msg.ssh {
        matrix.insert((p.from, p.to), p.clone());
    }
    let interval = if cfg.net.ssh_check_interval_secs == 0 {
        crate::config::DEFAULT_SSH_CHECK_INTERVAL_SECS
    } else {
        cfg.net.ssh_check_interval_secs
    };
    println!("ssh:");
    let lines = crate::sshmatrix::build_ssh_report(
        &msg.nodes,
        &matrix,
        crate::checks::chrono_pseudo::Ts::now().unix_ms(),
        interval,
    );
    if lines.is_empty() {
        println!("  (none configured)");
    } else {
        for l in lines {
            println!("{l}");
        }
    }
    println!();
    // M3.5: docker containers per node. Live daemon -> straight from the
    // gossip-shared table; disabled interval -> explicit marker; a table
    // with no rows yet -> honest "(no data)".
    println!("docker:");
    if cfg.net.docker_check_interval_secs == 0 {
        println!("  (disabled)");
    } else {
        let mut table: crate::docker::DockerTable = crate::docker::DockerTable::new();
        for p in &msg.docker {
            table.insert(p.node_id, p.clone());
        }
        let lines = crate::docker::build_docker_report(
            &msg.nodes,
            &table,
            crate::checks::chrono_pseudo::Ts::now().unix_ms(),
        );
        if lines.is_empty() {
            println!("  (no data)");
        } else {
            for l in lines {
                println!("{l}");
            }
        }
    }
    println!();
    // M3.7: tail of this node's own event history — confirmed state
    // transitions of what THIS node observes (sites, ssh pairs, peer
    // liveness, units). Best effort: missing/empty file = no events yet;
    // a stray non-JSON line falls back to raw text instead of failing.
    println!("events:");
    let events_path = dir_path.join("logs").join("events.jsonl");
    let tail: Vec<String> = std::fs::read_to_string(&events_path)
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(str::to_string)
        .collect();
    if tail.is_empty() {
        println!("  (no events yet)");
    } else {
        for line in tail.iter().rev().take(5).rev() {
            let rendered = match serde_json::from_str::<crate::events::Event>(line) {
                Ok(ev) => {
                    let change = match ev.change {
                        crate::events::EventChange::Down => "down",
                        crate::events::EventChange::Recovered => "recovered",
                    };
                    format!(
                        "{}  {:<24}  {}  {}",
                        ev.at_ms,
                        ev.target,
                        change,
                        ev.detail.as_deref().unwrap_or("")
                    )
                    .trim_end()
                    .to_string()
                }
                Err(_) => line.clone(),
            };
            println!("  {rendered}");
        }
    }
    Ok(())
}

// ---------- Stage 9-2: operator commands (thin wrappers over NodeClient) ----------

/// 9-2: port and secret of THIS node's daemon — the same dial `release
/// status` uses.
fn release_client(dir: &str) -> Result<(NodeClient, String)> {
    let cfg = load_cfg_for_api(dir)?;
    let addr = api_addr(&cfg);
    Ok((NodeClient::new(cfg.auth.network_secret.as_str().into(), cfg.self_id), addr))
}

/// 9-2: a command that did not reach the daemon is NOT done. Say so with
/// the daemon's own reason (a refused `apply` carries its text) — there is
/// no offline fallback for a command.
fn release_cmd_error(what: &str, addr: &str, e: &anyhow::Error) -> anyhow::Error {
    anyhow::anyhow!("{what}: демон на {addr} не выполнил команду — {e:#}")
}

/// 9-2: the three modes of DECISIONS §3. `off` is not one: `manual` is its
/// replacement.
fn parse_update_mode(s: &str) -> Result<crate::release::UpdateMode> {
    match s.trim() {
        "auto" => Ok(crate::release::UpdateMode::Auto),
        "staged" => Ok(crate::release::UpdateMode::Staged),
        "manual" => Ok(crate::release::UpdateMode::Manual),
        other => anyhow::bail!("неизвестный режим {other:?}: ожидается auto | staged | manual"),
    }
}

fn mode_name(mode: &crate::release::UpdateMode) -> &'static str {
    match mode {
        crate::release::UpdateMode::Auto => "auto",
        crate::release::UpdateMode::Staged => "staged",
        crate::release::UpdateMode::Manual => "manual",
    }
}

fn parse_version(s: &str) -> Result<semver::Version> {
    semver::Version::parse(s.trim())
        .with_context(|| format!("не похоже на версию (например 0.3.0): {s:?}"))
}

/// 9-2: the one line `release mode` / `release pin` print: policy and hold.
fn format_update_policy(cfg: &crate::release::UpdateConfig) -> String {
    format!(
        "mode {}, pin {}",
        mode_name(&cfg.mode),
        cfg.pin.as_ref().map(|v| v.to_string()).unwrap_or_else(|| "нет".to_string())
    )
}

/// 9-2: the answer of the update loop as one line, plus a second one when
/// the node cannot restart itself and names the command for the operator.
fn format_command_outcome(
    verb: &str,
    version: &semver::Version,
    out: &crate::release::CommandOutcome,
) -> String {
    let blocked = out.blocked.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(", ");
    let target = out.target.as_ref().map(|v| v.to_string()).unwrap_or_else(|| "-".to_string());
    let mut text = format!(
        "{verb} {version}: state {}, target {target}, blocked [{blocked}] — {}",
        out.state.as_str(),
        out.reason
    );
    if let Some(cmd) = &out.restart_cmd {
        text.push_str(&format!("\nнода не может перезапуститься сама — выполни: {cmd}"));
    }
    text
}

/// 9-2: `echoeye release mode <auto|staged|manual> [DIR]` — the update
/// policy of THIS node's daemon; the daemon writes `update.toml` (stage 7a).
/// Returns the saved config (printed as one line).
pub async fn release_mode(dir: &str, mode: &str) -> Result<crate::release::UpdateConfig> {
    let mode = parse_update_mode(mode)?;
    let (client, addr) = release_client(dir)?;
    let saved = client
        .release_mode(&addr, mode)
        .await
        .map_err(|e| release_cmd_error("release mode", &addr, &e))?;
    println!("{}", format_update_policy(&saved));
    Ok(saved)
}

/// 9-2: `echoeye release pin <v> [DIR]` holds one version, `pin --clear`
/// drops the hold. Exactly one of the two — checked before any network I/O.
pub async fn release_pin(
    dir: &str,
    version: Option<&str>,
    clear: bool,
) -> Result<crate::release::UpdateConfig> {
    let pin = match (version, clear) {
        (Some(_), true) => anyhow::bail!("release pin: либо версия, либо --clear — не оба сразу"),
        (None, false) => anyhow::bail!("release pin: укажи версию (например 0.3.0) или --clear"),
        (Some(v), false) => Some(parse_version(v)?),
        (None, true) => None,
    };
    let (client, addr) = release_client(dir)?;
    let saved = client
        .release_pin(&addr, pin)
        .await
        .map_err(|e| release_cmd_error("release pin", &addr, &e))?;
    println!("{}", format_update_policy(&saved));
    Ok(saved)
}

/// 9-2: `echoeye release apply <v> [DIR]` — switch THIS node to a version
/// that is already downloaded (state `staged`); the update loop does the
/// rest. Returns the loop's answer (printed as one or two lines).
pub async fn release_apply(dir: &str, version: &str) -> Result<crate::release::CommandOutcome> {
    let version = parse_version(version)?;
    let (client, addr) = release_client(dir)?;
    let out = client
        .release_apply(&addr, version.clone())
        .await
        .map_err(|e| release_cmd_error("release apply", &addr, &e))?;
    println!("{}", format_command_outcome("apply", &version, &out));
    Ok(out)
}

/// 9-2: `echoeye release unblock <v> [DIR]` — remove a version from THIS
/// node's local deny-list (idempotent, never restarts the node).
pub async fn release_unblock(dir: &str, version: &str) -> Result<crate::release::CommandOutcome> {
    let version = parse_version(version)?;
    let (client, addr) = release_client(dir)?;
    let out = client
        .release_unblock(&addr, version.clone())
        .await
        .map_err(|e| release_cmd_error("release unblock", &addr, &e))?;
    println!("{}", format_command_outcome("unblock", &version, &out));
    Ok(out)
}

// ---------- Stage 10a-3: release keygen and publish (DECISIONS §6, §7, answer 7) ----------

/// 10a-3: the oldest node version whose updater may install a release made
/// by `release publish` — the `min_runner` of the example manifest
/// (DECISIONS §1). Older nodes have no binary updater and ignore the
/// manifest altogether.
pub const RELEASE_MIN_RUNNER: &str = "0.3.0";

/// 10a-3: what `echoeye release publish` got on the command line.
#[derive(Debug)]
pub struct ReleasePublishArgs {
    /// Directory containing network.toml — of the SEED node: the file is
    /// copied under `<dir>/releases/<version>/` and announced to its daemon.
    pub dir: String,
    /// The built binary to release.
    pub artifact: String,
    /// The private release key (0600); `None` = `~/.config/echoeye/release.key`.
    pub key: Option<String>,
    /// Target triple of the artifact; `None` = the target of THIS binary.
    pub target: Option<String>,
    /// Stand builds only: skip the "HEAD is exactly tag v<version> on a
    /// clean tree" check. Never set for a production release.
    pub skip_tag_check: bool,
}

/// What `release publish` did — for the one who runs it.
#[derive(Debug)]
pub struct PublishedSummary {
    pub version: String,
    /// `<dir>/releases/<version>/echoeye` — in place before the announce.
    pub file: std::path::PathBuf,
    pub sha256: String,
    pub key_id: String,
    /// The seed node already held this exact envelope.
    pub same: bool,
}

/// 10a-3: `echoeye release keygen` without the printing: a fresh ed25519
/// release key goes to `path` (created 0600; an existing file is never
/// touched — the library is fail-closed) and the PUBLIC key as 64 hex chars
/// is what the command may print. The seed stays in the file.
pub fn release_keygen_to(path: &Path) -> Result<String> {
    let key = crate::release::generate_release_key();
    crate::release::write_release_key_file(path, &key)
}

/// 10a-3: `echoeye release keygen [--out <path>]` — print ONLY the public
/// key (so `PUB=$(echoeye release keygen)` works); the path is the
/// operator's own, default `~/.config/echoeye/release.key`. Returns the
/// public key.
pub fn release_keygen(out: Option<&str>) -> Result<String> {
    let path = match out {
        Some(o) => std::path::PathBuf::from(o),
        None => crate::release::default_release_key_path()?,
    };
    let pubkey = release_keygen_to(&path)?;
    println!("{pubkey}");
    Ok(pubkey)
}

/// 10a-3: the private key `release publish` signs with: `--key <path>`,
/// else `~/.config/echoeye/release.key` (DECISIONS §6).
fn release_key_path(key: Option<&str>) -> Result<std::path::PathBuf> {
    match key {
        Some(k) => Ok(std::path::PathBuf::from(k)),
        None => crate::release::default_release_key_path(),
    }
}

/// 10a-3: the version the artifact itself prints (`<artifact> --version`):
/// the LAST whitespace-separated token of its output (clap prints
/// `echoeye 0.2.0`). A failed run or empty output is an error.
pub fn artifact_version(artifact: &Path) -> Result<String> {
    let out = std::process::Command::new(artifact)
        .arg("--version")
        .output()
        .with_context(|| format!("не запустился {} --version", artifact.display()))?;
    anyhow::ensure!(
        out.status.success(),
        "{} --version завершился с {}",
        artifact.display(),
        out.status
    );
    let text = String::from_utf8_lossy(&out.stdout);
    let version = text
        .split_whitespace()
        .next_back()
        .with_context(|| format!("{} --version ничего не напечатал", artifact.display()))?;
    Ok(version.to_string())
}

/// 10a-3: a production release is signed only from the checkout it was
/// built from: `repo` is a git tree whose HEAD is EXACTLY the tag
/// `v<version>` and whose tree is clean. The stand skips this with
/// `--skip-tag-check` (its versions carry no tags, DECISIONS §11).
pub fn release_checkout_check(repo: &Path, version: &str) -> Result<()> {
    let git = |args: &[&str]| -> Result<String> {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(args)
            .output()
            .context("git не найден: проверка тега невозможна")?;
        anyhow::ensure!(
            out.status.success(),
            "git {} в {} завершился с {}: {}",
            args.join(" "),
            repo.display(),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    let tag = git(&["describe", "--tags", "--exact-match", "HEAD"])?;
    anyhow::ensure!(
        tag == format!("v{version}"),
        "HEAD — это тег {tag:?}, а для релиза {version} нужен ровно v{version}"
    );
    let dirty = git(&["status", "--porcelain"])?;
    anyhow::ensure!(
        dirty.is_empty(),
        "рабочее дерево {} не чистое:\n{dirty}",
        repo.display()
    );
    Ok(())
}

/// 10a-3: `echoeye release publish` — sign a built artifact as THIS binary's
/// version (`CARGO_PKG_VERSION`), seed the copy under
/// `<dir>/releases/<version>/` and announce it to the seed node's daemon.
/// Order: the key (fail-closed) → the artifact's own `--version` must equal
/// this binary's → the release-checkout check (unless skipped) → the node's
/// `network.toml` → [`crate::release::publish_local`] → `POST
/// /api/release/announce`. Nothing is written under `<dir>` before every
/// local check has passed; if the daemon then refuses, the seeded file
/// stays (the next run overwrites it) and the command fails.
pub async fn release_publish(args: &ReleasePublishArgs) -> Result<PublishedSummary> {
    let version = env!("CARGO_PKG_VERSION");
    let key = crate::release::load_release_key(&release_key_path(args.key.as_deref())?)?;
    let artifact = std::path::PathBuf::from(&args.artifact);
    let built_as = artifact_version(&artifact)?;
    anyhow::ensure!(
        built_as == version,
        "артефакт {} сообщает версию {built_as:?}, а этот бинарь — {version:?}: собери publish из той же версии",
        artifact.display()
    );
    if !args.skip_tag_check {
        let repo = std::env::current_dir().context("нет текущего каталога")?;
        release_checkout_check(&repo, version)?;
    }
    let (client, addr) = release_client(&args.dir)?;
    let target = args.target.clone().unwrap_or_else(crate::release::current_target);
    let published = crate::release::publish_local(
        Path::new(&args.dir),
        &artifact,
        version,
        &key,
        &target,
        RELEASE_MIN_RUNNER,
    )?;
    let reply = client
        .release_announce(&addr, &published.announce.payload, &published.announce.sig)
        .await
        .map_err(|e| release_cmd_error("release publish", &addr, &e))?;
    anyhow::ensure!(reply.ok, "демон на {addr} не принял релиз {version}");
    anyhow::ensure!(
        reply.version == version,
        "демон на {addr} ответил версией {:?}, а выпускалась {version:?}",
        reply.version
    );
    let summary = PublishedSummary {
        version: version.to_string(),
        file: published.file.clone(),
        sha256: published
            .manifest
            .artifacts
            .first()
            .map(|a| a.sha256.clone())
            .unwrap_or_default(),
        key_id: published.manifest.key_id.clone(),
        same: reply.same,
    };
    println!(
        "release {version}: подписан и выложен {}, sha256 {}, key {}",
        summary.file.display(),
        summary.sha256,
        summary.key_id
    );
    println!(
        "демон на {addr}: {}",
        if reply.same {
            "уже имел этот релиз"
        } else {
            "принял релиз — gossip разнесёт его по мешу"
        }
    );
    Ok(summary)
}

/// 8c-2: `echoeye release status [DIR]` — print the release report of this
/// node and its neighbours. A live daemon answers `GET /api/release/status`;
/// if the daemon is unreachable (or older than 0.3.0) the report is rebuilt
/// from local files only — no peer rows, their relstat lives in the daemon.
/// Either way the command exits 0; only a missing/broken `network.toml` fails.
pub async fn release_status(dir: &str) -> Result<()> {
    let cfg = load_cfg_for_api(dir)?;
    let addr = api_addr(&cfg);
    let client = NodeClient::new(cfg.auth.network_secret.as_str().into(), cfg.self_id);
    match client.release_status(&addr).await {
        Ok(report) => {
            print!("{}", format_release_status(&report, &format!("live daemon at {addr}")));
        }
        Err(e) => {
            let report = offline_release_report(Path::new(dir), &cfg);
            let source = format!(
                "local files — демон на {addr} не ответил на /api/release/status ({})",
                short_error(&e)
            );
            print!("{}", format_release_status(&report, &source));
        }
    }
    Ok(())
}

/// 8c-2: build the same `ReleaseStatusReport` from local files only — no
/// network, no daemon, no panics. Used when the daemon is unreachable or
/// too old for `/api/release/status`: own block from `update-state.json`
/// (absent → a fresh Idle document, exactly what the daemon's
/// `publish_relstat` publishes for such a node; unreadable/malformed →
/// `None`, never an error), latest from the verified release cache. Peers
/// are NOT invented here — their relstat lives only in the daemon, so the
/// node list is this node alone.
pub fn offline_release_report(
    dir: &Path,
    cfg: &NetworkConfig,
) -> crate::release::ReleaseStatusReport {
    let loaded = crate::release::load_update_config(dir);
    let pubkey = crate::release::release_pubkey().ok().flatten();
    let ann = crate::release::load_release_cache(dir, pubkey.as_ref());
    let latest = crate::release::latest_release_version(ann.as_ref(), pubkey.as_ref());
    let key_id = pubkey.as_ref().map(crate::release::key_id);
    let own = crate::release::load_own_status(dir, &loaded.config)
        .ok()
        .map(|(rs, st)| crate::release::own_release_block(&rs, &st, latest.as_ref(), key_id));
    let self_name = cfg
        .nodes
        .iter()
        .find(|n| n.id == cfg.self_id)
        .map(|n| n.name.clone())
        .unwrap_or_else(|| cfg.self_name.clone());
    crate::release::build_release_report(
        &[(cfg.self_id, self_name)],
        cfg.self_id,
        own.as_ref(),
        &[],
        latest.as_ref(),
        &std::collections::HashMap::new(),
    )
}

/// 8c-2: render a `ReleaseStatusReport` as the text `echoeye release status`
/// prints — the own-node block, the table of nodes and the totals line; the
/// same data as `/api/health`, nothing is computed here. Pure and
/// deterministic: every line ends with `\n`, no line ends with a space,
/// an absent version prints as `-`, enums use their wire spellings.
pub fn format_release_status(
    report: &crate::release::ReleaseStatusReport,
    source_line: &str,
) -> String {
    let mut out = format!("source: {source_line}\n");
    match report.own.as_ref() {
        Some(o) => push_own_block(&mut out, o),
        None => out.push_str(OWN_MISSING),
    }
    push_nodes_table(&mut out, &report.nodes);
    out.push_str(&format!(
        "latest {}, отстали {}, провалов {}\n",
        version_text(report.latest.as_ref()),
        report.behind_count,
        report.failed_count
    ));
    out
}

/// Own-node block of the report: five lines, continuation lines indented
/// to the width of `own: ` (5 spaces); absent versions/attempts → `-`.
fn push_own_block(out: &mut String, o: &crate::release::ReleaseOwnBlock) {
    let pending = o
        .pending
        .as_ref()
        .map(|p| p.version.to_string())
        .unwrap_or_else(|| "-".to_string());
    out.push_str(&format!(
        "own: running {}  latest {}  state {}\n",
        o.running,
        version_text(o.latest.as_ref()),
        enum_text(&o.state)
    ));
    out.push_str(&format!(
        "     target {}  previous {}  pending {}\n",
        version_text(o.target.as_ref()),
        version_text(o.previous.as_ref()),
        pending
    ));
    out.push_str(&format!(
        "     mode {}  wave {}  have {}  key {}\n",
        enum_text(&o.mode),
        o.wave,
        join_versions(&o.have),
        dash_if_empty(o.key_id.clone())
    ));
    match o.attempt.as_ref() {
        Some(a) => out.push_str(&format!(
            "     attempt {}: {}\n",
            a.version,
            enum_text(&a.outcome)
        )),
        None => out.push_str("     attempt -\n"),
    }
    out.push_str(&format!(
        "     waits: {}\n",
        dash_if_empty(o.wait_reason.clone())
    ));
}

/// Nodes table: header in the layout of (д), one row per node in report
/// order (`*` marks this node; flags `[отстала]`/`[провал]` go after the
/// waits column). An empty report prints a one-line note instead.
fn push_nodes_table(out: &mut String, nodes: &[crate::release::ReleaseNodeRow]) {
    if nodes.is_empty() {
        out.push_str("nodes: (нет данных ни по одной ноде)\n");
        return;
    }
    out.push_str("nodes:\n");
    out.push_str(&format!(
        "  {:>3}  {:<16}  {:<18}  {:<6}  {:<4}  {:<20}  {}\n",
        "id", "name", "version", "mode", "wave", "attempt", "waits"
    ));
    for r in nodes {
        let mut name = r.name.clone();
        if r.is_self {
            name.push('*');
        }
        let mode = r
            .mode
            .as_ref()
            .map(enum_text)
            .unwrap_or_else(|| "-".to_string());
        let wave = r.wave.map(|w| w.to_string()).unwrap_or_else(|| "-".to_string());
        let attempt = r
            .attempt
            .as_ref()
            .map(|a| format!("{}: {}", a.version, enum_text(&a.outcome)))
            .unwrap_or_else(|| "-".to_string());
        let mut flags = String::new();
        if r.behind {
            flags.push_str("  [отстала]");
        }
        if r.failed {
            flags.push_str("  [провал]");
        }
        out.push_str(&format!(
            "  {:>3}  {:<16}  {:<18}  {:<6}  {:<4}  {:<20}  {}{}\n",
            r.id,
            name,
            r.version,
            mode,
            wave,
            attempt,
            dash_if_empty(r.wait_reason.clone()),
            flags
        ));
    }
}

/// No own block at all: the update loop has not published anything yet, or
/// `update-state.json` is unreadable.
const OWN_MISSING: &str =
    "own: (нет данных — update-луп ещё ничего не опубликовал или update-state.json не читается)\n";

/// Wire spelling of a serde enum (`auto`/`staged`/`manual`, `idle`/`waiting`,
/// `healthy`/`rolled-back`/`failed`); anything that does not serialise to a
/// string prints as `-`.
fn enum_text<T: serde::Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(serde_json::Value::String(s)) => s,
        _ => "-".to_string(),
    }
}

/// `Some(version)` → its text, `None` → `-`.
fn version_text(v: Option<&semver::Version>) -> String {
    v.map(|x| x.to_string()).unwrap_or_else(|| "-".to_string())
}

/// Versions joined with ", "; an empty list prints as `-`.
fn join_versions(have: &[semver::Version]) -> String {
    if have.is_empty() {
        "-".to_string()
    } else {
        have.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ")
    }
}

/// Some(non-empty) text as is, otherwise `-` — so no line ends with a space.
fn dash_if_empty(s: Option<String>) -> String {
    s.filter(|s| !s.is_empty()).unwrap_or_else(|| "-".to_string())
}

/// First line of an error (anyhow `{:#}` chain), at most 160 characters —
/// it has to fit on the single `source:` line.
fn short_error(e: &anyhow::Error) -> String {
    let text = format!("{e:#}");
    let first = text.split('\n').next().unwrap_or("");
    first.chars().take(160).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("em-m37b-cli-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[tokio::test]
    async fn status_events_section_tolerates_missing_and_present_file() {
        // No daemon on a privileged port: instant connection refusal, so
        // status takes its "daemon offline" path and must still render
        // the events section — with no events.jsonl at all.
        let mut cfg = NetworkConfig::bootstrap("s".into(), "n1".into());
        cfg.net.listen_port = 1;
        let dir = tmp("missing");
        cfg.save(&dir.join("network.toml")).unwrap();
        assert!(status(dir.to_str().unwrap()).await.is_ok(), "missing events file must not fail status");

        // With a populated events file (plus one junk line to prove the
        // best-effort parse) status must succeed as well.
        let dir2 = tmp("present");
        std::fs::create_dir_all(dir2.join("logs")).unwrap();
        cfg.save(&dir2.join("network.toml")).unwrap();
        std::fs::write(
            dir2.join("logs").join("events.jsonl"),
            concat!(
                "{\"at_ms\":1,\"target\":\"site:x\",\"change\":\"down\",\"detail\":null}\n",
                "{\"at_ms\":2,\"target\":\"node:2\",\"change\":\"recovered\",\"detail\":null}\n",
                "not-json-at-all\n",
            ),
        )
        .unwrap();
        assert!(status(dir2.to_str().unwrap()).await.is_ok(), "events file (with junk line) must not fail status");
    }

    // ---------- M4.1-b: ntfy wiring + ntfy-test CLI ----------

    /// What the fake ntfy captured (header publish form): request
    /// path + `Title`/`Priority`/`Tags` headers + plain-text body.
    #[derive(Debug, Clone)]
    struct Captured {
        path: String,
        title: Option<String>,
        priority: Option<u8>,
        tags: Vec<String>,
        message: String,
    }

    /// Decode one header value as UTF-8 (to_str rejects the "—" of a
    /// parent-suffixed title as non-ASCII).
    fn header_str(h: &axum::http::HeaderMap, name: &str) -> Option<String> {
        h.get(name).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
    }

    /// Minimal fake ntfy (real axum on loopback), same shape as the
    /// harness in ntfy.rs: capture (path, headers, body) of every
    /// POST on the topic route.
    async fn spawn_fake_ntfy(
        status: axum::http::StatusCode,
    ) -> (u16, Arc<std::sync::Mutex<Vec<Captured>>>) {
        let sink: Arc<std::sync::Mutex<Vec<Captured>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink_route = sink.clone();
        let routes = axum::Router::new().route(
            "/test-topic",
            axum::routing::post(
                move |uri: axum::http::Uri, headers: axum::http::HeaderMap, body: String| {
                    let sink = sink_route.clone();
                    async move {
                        sink.lock().unwrap().push(Captured {
                            path: uri.path().to_string(),
                            title: header_str(&headers, "title"),
                            priority: header_str(&headers, "priority")
                                .and_then(|v| v.parse().ok()),
                            tags: header_str(&headers, "tags")
                                .map(|v| {
                                    v.split(',')
                                        .map(str::trim)
                                        .filter(|t| !t.is_empty())
                                        .map(str::to_string)
                                        .collect()
                                })
                                .unwrap_or_default(),
                            message: body,
                        });
                        status
                    }
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
        (port, sink)
    }

    /// Poll with an ASYNC sleep: the forwarder task shares this
    /// current-thread runtime, a blocking std sleep would starve it
    /// (lesson from M4.1-a).
    async fn wait_for<F: Fn() -> bool>(cond: F) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !cond() {
            assert!(std::time::Instant::now() < deadline, "condition not met within 10s");
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    fn ntfy_cfg(port: u16) -> crate::ntfy::NtfySection {
        crate::ntfy::NtfySection {
            url: format!("http://127.0.0.1:{port}"),
            topic: "test-topic".into(),
            priority_down: 4,
            priority_recovered: 3,
        }
    }

    #[tokio::test]
    async fn wire_ntfy_without_channel_stays_silent() {
        // No local [ntfy] AND no network channel: the forwarder is
        // STILL wired (M4.4 always-subscribe), consumes the event and
        // pushes nothing — the legacy silent behavior by resolution,
        // not by absence of a subscription.
        let (port, sink) = spawn_fake_ntfy(axum::http::StatusCode::OK).await;
        let mut cfg = NetworkConfig::bootstrap("s".into(), "n1".into());
        cfg.net.flap_fail_threshold = 2;
        assert!(cfg.ntfy.is_none());
        // Point a WOULD-BE network channel at the fake so any bug in
        // the resolution would land there — but never install it.
        let state = Arc::new(transport::NodeState::new(cfg.clone()));

        let handle = wire_ntfy(&state, &cfg)
            .expect("M4.4: the forwarder is always wired (Some)");
        assert!(!handle.is_finished());

        // Drive the recorder to a confirmed down; a second subscriber
        // (our own tap) observes the event — an observable precondition
        // for "the forwarder saw it too and chose silence".
        let mut my_rx = state.events.lock().unwrap().subscribe();
        {
            let mut rec = state.events.lock().unwrap();
            rec.observe("site:x", true, 1, None);
            rec.observe("site:x", false, 2, Some("HTTP 500"));
            rec.observe("site:x", false, 3, Some("HTTP 500"));
        }
        let seen = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            my_rx.recv(),
        )
        .await
        .expect("the confirmed event fans out to every subscriber")
        .expect("recorder tap stays open");
        assert_eq!(seen.target, "site:x");
        // Grace window for a (wrong) push to land, then the verdict.
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        assert!(
            sink.lock().unwrap().is_empty(),
            "no channel => no push, ever: {:?}",
            sink.lock().unwrap()
        );
        assert!(!handle.is_finished(), "the forwarder survives silence");
        let _ = port;
    }

    #[tokio::test]
    async fn wire_ntfy_picks_up_network_channel_without_restart() {
        // THE M4.4 proof: the node starts with NO channel (event
        // consumed silently), the network channel arrives mid-flight
        // (gossip merge — here: apply_channel), and the NEXT confirmed
        // event pushes through it. No task restarted, no rewiring.
        let (port, sink) = spawn_fake_ntfy(axum::http::StatusCode::OK).await;
        let mut cfg = NetworkConfig::bootstrap("s".into(), "n1".into());
        cfg.net.flap_fail_threshold = 2;
        let state = Arc::new(transport::NodeState::new(cfg.clone()));
        let _ = wire_ntfy(&state, &cfg);

        // Event #1 (down) with no channel: silent, observed via our tap.
        let mut my_rx = state.events.lock().unwrap().subscribe();
        {
            let mut rec = state.events.lock().unwrap();
            rec.observe("site:x", true, 1, None);
            rec.observe("site:x", false, 2, Some("HTTP 500"));
            rec.observe("site:x", false, 3, Some("HTTP 500"));
        }
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), my_rx.recv())
            .await
            .expect("down event fanned out");
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        assert!(sink.lock().unwrap().is_empty(), "no channel yet => no push");

        // The network channel arrives (as a gossip merge would deliver).
        state.apply_channel(Some(&crate::channels::ChannelState {
            version: 1,
            channel: Some(crate::channels::DeliveryChannel::Ntfy {
                url: format!("http://127.0.0.1:{port}"),
                topic: "test-topic".into(),
                priority_down: 4,
                priority_recovered: 3,
            }),
        }));

        // Event #2 (recovered) pushes through the fresh channel; no
        // parent elected => no suffix in the title.
        {
            let mut rec = state.events.lock().unwrap();
            rec.observe("site:x", true, 4, Some("200 OK"));
        }
        wait_for(|| !sink.lock().unwrap().is_empty()).await;
        let got = { sink.lock().unwrap().pop().unwrap() };
        assert_eq!(got.path, "/test-topic", "the NETWORK channel's endpoint");
        assert_eq!(got.title.as_deref(), Some("echoeye n1: RECOVERED site:x"));
        assert_eq!(got.priority, Some(3));
    }

    #[tokio::test]
    async fn wire_ntfy_local_section_overrides_network_channel() {
        // Local [ntfy] beats the network channel (per-node override):
        // two fakes, local -> fake1, network -> fake2; the push must
        // land ONLY on fake1.
        let (port1, sink1) = spawn_fake_ntfy(axum::http::StatusCode::OK).await;
        let (port2, sink2) = spawn_fake_ntfy(axum::http::StatusCode::OK).await;
        let mut cfg = NetworkConfig::bootstrap("s".into(), "n1".into());
        cfg.net.flap_fail_threshold = 2;
        cfg.ntfy = Some(ntfy_cfg(port1));
        let state = Arc::new(transport::NodeState::new(cfg.clone()));
        let _ = wire_ntfy(&state, &cfg);
        // A LIVE network channel exists and points elsewhere.
        state.apply_channel(Some(&crate::channels::ChannelState {
            version: 7,
            channel: Some(crate::channels::DeliveryChannel::Ntfy {
                url: format!("http://127.0.0.1:{port2}"),
                topic: "test-topic".into(),
                priority_down: 4,
                priority_recovered: 3,
            }),
        }));

        {
            let mut rec = state.events.lock().unwrap();
            rec.observe("site:x", true, 1, None);
            rec.observe("site:x", false, 2, Some("HTTP 500"));
            rec.observe("site:x", false, 3, Some("HTTP 500"));
        }
        wait_for(|| !sink1.lock().unwrap().is_empty()).await;
        let got = { sink1.lock().unwrap().pop().unwrap() };
        assert_eq!(got.path, "/test-topic");
        assert_eq!(got.title.as_deref(), Some("echoeye n1: DOWN site:x"));
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        assert!(
            sink2.lock().unwrap().is_empty(),
            "the network channel must stay untouched under a local override: {:?}",
            sink2.lock().unwrap()
        );
    }

    #[tokio::test]
    async fn wire_ntfy_title_carries_parent_only_when_other_node() {
        let (port, sink) = spawn_fake_ntfy(axum::http::StatusCode::OK).await;
        let mut cfg = NetworkConfig::bootstrap("s".into(), "n1".into());
        cfg.net.flap_fail_threshold = 2;
        cfg.ntfy = Some(ntfy_cfg(port));
        // A second node exists and is the parent.
        cfg.nodes.push(crate::config::NodeEntry {
            id: 2,
            name: "d1337".into(),
            public_key: None,
            address: None,
            ssh: None,
        });
        cfg.recompute_hash();
        let state = Arc::new(transport::NodeState::new(cfg.clone()));
        let _ = wire_ntfy(&state, &cfg);
        *state.parent.write().unwrap() = Some(2);

        {
            let mut rec = state.events.lock().unwrap();
            rec.observe("site:x", true, 1, None);
            rec.observe("site:x", false, 2, Some("HTTP 500"));
            rec.observe("site:x", false, 3, Some("HTTP 500"));
        }
        wait_for(|| !sink.lock().unwrap().is_empty()).await;
        let down = { sink.lock().unwrap().pop().unwrap() };
        assert_eq!(
            down.title.as_deref(),
            Some("echoeye n1: DOWN site:x — parent d1337"),
            "push from a CHILD carries the parent routing hint"
        );

        // THIS node becomes the parent: its own pushes drop the suffix.
        *state.parent.write().unwrap() = Some(1);
        {
            let mut rec = state.events.lock().unwrap();
            rec.observe("site:x", true, 4, Some("200 OK"));
        }
        wait_for(|| !sink.lock().unwrap().is_empty()).await;
        let rec_ev = { sink.lock().unwrap().pop().unwrap() };
        assert_eq!(
            rec_ev.title.as_deref(),
            Some("echoeye n1: RECOVERED site:x"),
            "the parent never self-references in its own title"
        );
    }

    #[tokio::test]
    async fn wire_ntfy_subscribes_recorder_and_pushes_down_event() {
        let (port, sink) = spawn_fake_ntfy(axum::http::StatusCode::OK).await;
        let mut cfg = NetworkConfig::bootstrap("s".into(), "n1".into());
        cfg.net.flap_fail_threshold = 2;
        cfg.ntfy = Some(ntfy_cfg(port));
        let state = Arc::new(transport::NodeState::new(cfg.clone()));

        let handle = wire_ntfy(&state, &cfg).expect("[ntfy] configured => forwarder wired");
        assert!(!handle.is_finished(), "forwarder must stay alive");

        // Drive the recorder exactly like the monitor loops do (short
        // std-mutex scope, no await inside): up baseline, then two misses
        // — threshold 2 confirms the down on the second, which must flow
        // through the tap to the fake ntfy.
        {
            let mut rec = state.events.lock().unwrap();
            rec.observe("site:x", true, 1, None);
            rec.observe("site:x", false, 2, Some("HTTP 500"));
            rec.observe("site:x", false, 3, Some("HTTP 500"));
        }
        wait_for(|| !sink.lock().unwrap().is_empty()).await;
        let got = { sink.lock().unwrap().pop().unwrap() };
        assert_eq!(got.path, "/test-topic");
        assert_eq!(got.title.as_deref(), Some("echoeye n1: DOWN site:x"));
        assert_eq!(got.priority, Some(4));
        assert_eq!(got.tags, ["rotating_light"]);
        assert_eq!(got.message, "HTTP 500");
    }

    #[tokio::test]
    async fn ntfy_test_without_section_fails_with_clear_error() {
        let cfg = NetworkConfig::bootstrap("s".into(), "n1".into());
        let dir = tmp("ntfy-test-missing");
        cfg.save(&dir.join("network.toml")).unwrap();
        let err = ntfy_test(dir.to_str().unwrap())
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("[ntfy]"),
            "error must point at the missing section: {err}"
        );
        assert!(
            err.to_string().contains("channel-set"),
            "error must hint the M4.4 way out: {err}"
        );
    }

    #[tokio::test]
    async fn ntfy_test_falls_back_to_channel_cache() {
        // M4.4: a child node without [ntfy] carries the network channel
        // in channel.json — ntfy-test must check THAT channel too
        // (files only, no daemon involved).
        let (port, sink) = spawn_fake_ntfy(axum::http::StatusCode::OK).await;
        let cfg = NetworkConfig::bootstrap("s".into(), "n1".into());
        assert!(cfg.ntfy.is_none());
        let dir = tmp("ntfy-test-cache");
        cfg.save(&dir.join("network.toml")).unwrap();
        crate::channels::save_cache(
            &dir,
            &crate::channels::ChannelState {
                version: 3,
                channel: Some(crate::channels::DeliveryChannel::Ntfy {
                    url: format!("http://127.0.0.1:{port}"),
                    topic: "test-topic".into(),
                    priority_down: 4,
                    priority_recovered: 3,
                }),
            },
        );

        ntfy_test(dir.to_str().unwrap())
            .await
            .expect("the cached network channel answers the check");
        wait_for(|| !sink.lock().unwrap().is_empty()).await;
        let got = { sink.lock().unwrap().pop().unwrap() };
        assert_eq!(got.path, "/test-topic", "push went through the CACHED channel");
        assert_eq!(got.title.as_deref(), Some("echoeye test from n1"));
    }

    // ---------- M4.4: channel-set / channel-clear CLI ----------

    /// A live router standing in for the parent daemon, plus the dir
    /// whose network.toml points the CLI at it (secret + listen_port).
    async fn spawn_parent_api_dir(
        tag: &str,
        elect_parent: bool,
    ) -> (
        Arc<transport::NodeState>,
        std::path::PathBuf,
    ) {
        let mut cfg = NetworkConfig::bootstrap("s".into(), "n1".into());
        cfg.self_id = 1;
        let state = Arc::new(transport::NodeState::new(cfg.clone()));
        if elect_parent {
            *state.parent.write().unwrap() = Some(1);
        }
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        cfg.net.listen_port = l.local_addr().unwrap().port();
        cfg.recompute_hash();
        let dir = tmp(tag);
        cfg.save(&dir.join("network.toml")).unwrap();
        let s = state.clone();
        tokio::spawn(async move { axum::serve(l, transport::router(s)).await.unwrap() });
        (state, dir)
    }

    #[tokio::test]
    async fn channel_set_and_clear_cli_talk_to_the_parent_daemon() {
        let (state, dir) = spawn_parent_api_dir("chan-set", true).await;

        channel_set(
            dir.to_str().unwrap(),
            "http://127.0.0.1:9999",
            "test-topic",
            None,
            None,
        )
        .await
        .expect("parent daemon accepts the set");
        {
            let st = state.channels.read().unwrap();
            assert_eq!(st.version, 1);
            assert_eq!(st.channel.as_ref().unwrap().to_ntfy_params().topic, "test-topic");
        }

        // Replace: version bumps, topic swaps.
        channel_set(
            dir.to_str().unwrap(),
            "http://127.0.0.1:9999",
            "test-topic-2",
            Some(5),
            Some(2),
        )
        .await
        .expect("parent daemon accepts the replace");
        {
            let st = state.channels.read().unwrap();
            assert_eq!(st.version, 2);
            let params = st.channel.as_ref().unwrap().to_ntfy_params();
            assert_eq!(params.topic, "test-topic-2");
            assert_eq!(params.priority_down, 5, "explicit priorities pass through");
            assert_eq!(params.priority_recovered, 2);
        }

        channel_clear(dir.to_str().unwrap())
            .await
            .expect("parent daemon accepts the clear");
        let st = state.channels.read().unwrap();
        assert_eq!((st.version, st.channel.clone()), (3, None));
    }

    #[tokio::test]
    async fn channel_set_cli_fails_clearly_on_non_parent() {
        // Daemon alive but NOT the parent -> 409 -> the CLI surfaces
        // the explanatory body, exit code non-zero.
        let (_state, dir) = spawn_parent_api_dir("chan-nonparent", false).await;
        let err = channel_set(dir.to_str().unwrap(), "http://127.0.0.1:9999", "test-topic", None, None)
            .await
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("parent node"),
            "the 409 body must reach the operator: {msg}"
        );
    }

    #[tokio::test]
    async fn channel_set_cli_fails_without_daemon() {
        // No daemon on a privileged port: instant refusal, clear error.
        let mut cfg = NetworkConfig::bootstrap("s".into(), "n1".into());
        cfg.net.listen_port = 1;
        let dir = tmp("chan-nodead");
        cfg.save(&dir.join("network.toml")).unwrap();
        assert!(channel_set(dir.to_str().unwrap(), "http://127.0.0.1:9999", "test-topic", None, None)
            .await
            .is_err());
    }

    // ---------- M4.4: parent line in status ----------

    #[test]
    fn parent_line_renders_live_and_offline_variants() {
        // Live with a known parent: name + id.
        let h = serde_json::json!({
            "status": "ok", "node": "n2",
            "parent": {"id": 1, "name": "d1337", "addr": "10.0.0.1:8686"}
        });
        assert_eq!(parent_line_from_health(&h), "parent: d1337 (id 1)");
        // Live, election not settled yet (parent: null).
        let h = serde_json::json!({"status": "ok", "node": "n1", "parent": null});
        assert_eq!(parent_line_from_health(&h), "parent: (not elected yet)");
        // Live, parent id known but not in the node table (name null).
        let h = serde_json::json!({
            "status": "ok", "node": "n2",
            "parent": {"id": 7, "name": null, "addr": null}
        });
        assert_eq!(parent_line_from_health(&h), "parent: (unnamed node id 7)");
        // Daemon offline: the honest constant (asserted verbatim — it
        // is what status prints next to "source: local network.toml").
        assert_eq!(PARENT_LINE_OFFLINE, "parent: (unknown — daemon offline)");
    }

    #[tokio::test]
    async fn ntfy_test_pushes_and_succeeds_against_fake_server() {
        let (port, sink) = spawn_fake_ntfy(axum::http::StatusCode::OK).await;
        let mut cfg = NetworkConfig::bootstrap("s".into(), "n1".into());
        cfg.ntfy = Some(ntfy_cfg(port));
        let dir = tmp("ntfy-test-ok");
        cfg.save(&dir.join("network.toml")).unwrap();

        // Ok(()) is what main turns into exit code 0.
        ntfy_test(dir.to_str().unwrap())
            .await
            .expect("2xx from ntfy => Ok (exit 0)");
        wait_for(|| !sink.lock().unwrap().is_empty()).await;
        let got = { sink.lock().unwrap().pop().unwrap() };
        assert_eq!(got.path, "/test-topic");
        assert_eq!(got.title.as_deref(), Some("echoeye test from n1"));
        assert!(
            got.message.contains("node n1"),
            "body must carry the node name: {:?}",
            got.message
        );
        assert_eq!(got.priority, Some(3), "channel check, not an alarm");
        assert!(
            got.tags.is_empty(),
            "the channel check carries no siren tags: {:?}",
            got.tags
        );
    }

    #[tokio::test]
    async fn ntfy_test_server_500_is_err_nonzero_exit_path() {
        let (port, _sink) = spawn_fake_ntfy(axum::http::StatusCode::INTERNAL_SERVER_ERROR).await;
        let mut cfg = NetworkConfig::bootstrap("s".into(), "n1".into());
        cfg.ntfy = Some(ntfy_cfg(port));
        let dir = tmp("ntfy-test-500");
        cfg.save(&dir.join("network.toml")).unwrap();
        // Err propagates out of main => non-zero exit code.
        assert!(
            ntfy_test(dir.to_str().unwrap()).await.is_err(),
            "5xx from the ntfy server must fail the command"
        );
    }

    #[test]
    fn mask_topic_keeps_first_three_chars_only() {
        assert_eq!(mask_topic("topsecret-topic-9"), "top…");
        assert_eq!(mask_topic("abcd"), "abc…");
        assert_eq!(mask_topic("abc"), "abc");
        assert_eq!(mask_topic(""), "");
    }

    // ---------- Stage 8c-2: release status CLI ----------
    use std::collections::HashMap;

    fn v(s: &str) -> semver::Version {
        semver::Version::parse(s).unwrap()
    }

    #[test]
    fn release_status_text_without_own_and_nodes() {
        // Nothing published yet and no neighbours: the two placeholder
        // lines plus the totals line — nothing else.
        let report = crate::release::build_release_report(&[], 1, None, &[], None, &HashMap::new());
        assert_eq!(
            format_release_status(&report, "x"),
            concat!(
                "source: x\n",
                "own: (нет данных — update-луп ещё ничего не опубликовал или update-state.json не читается)\n",
                "nodes: (нет данных ни по одной ноде)\n",
                "latest -, отстали 0, провалов 0\n",
            )
        );
    }

    /// Own block of the (е) example: node 1 on 0.2.1, waiting for wave 0,
    /// with a rolled-back 0.3.0 attempt behind it.
    fn sample_own() -> crate::release::ReleaseOwnBlock {
        crate::release::ReleaseOwnBlock {
            running: v("0.2.1"),
            latest: Some(v("0.3.0")),
            state: crate::release::ReleaseState::Waiting,
            target: Some(v("0.3.0")),
            previous: Some(v("0.2.0")),
            pending: None,
            mode: crate::release::UpdateMode::Auto,
            wave: 1,
            have: vec![v("0.2.0"), v("0.2.1")],
            attempt: Some(crate::release::NodeAttempt {
                version: v("0.3.0"),
                outcome: crate::release::AttemptOutcome::RolledBack,
            }),
            wait_reason: Some("жду волну 0".into()),
            key_id: Some("1a2b3c4d".into()),
        }
    }

    /// Peer 2 of the (е) example: healthy on 0.3.0, wave 2, no waits.
    fn sample_peers() -> Vec<crate::release::PeerRelstat> {
        vec![crate::release::PeerRelstat::new(
            "2",
            &crate::release::NodeReleaseStatus {
                running: v("0.3.0"),
                have: vec![],
                mode: crate::release::UpdateMode::Auto,
                wave: 2,
                attempt: Some(crate::release::NodeAttempt {
                    version: v("0.3.0"),
                    outcome: crate::release::AttemptOutcome::Healthy,
                }),
                wait_reason: None,
            },
        )]
    }

    #[test]
    fn release_status_text_own_block_rows_and_totals() {
        let latest = v("0.3.0");
        let own = sample_own();
        let peers = sample_peers();
        let nodes = vec![
            (1, "d1337".to_string()),
            (2, "vps2".to_string()),
            (5, "laptop".to_string()),
        ];
        let report =
            crate::release::build_release_report(&nodes, 1, Some(&own), &peers, Some(&latest), &HashMap::new());
        let text = format_release_status(&report, "live daemon at 127.0.0.1:8688");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 12, "{text}");
        assert_eq!(lines[0], "source: live daemon at 127.0.0.1:8688");
        assert_eq!(lines[1], "own: running 0.2.1  latest 0.3.0  state waiting");
        assert_eq!(lines[2], "     target 0.3.0  previous 0.2.0  pending -");
        assert_eq!(lines[3], "     mode auto  wave 1  have 0.2.0, 0.2.1  key 1a2b3c4d");
        assert_eq!(lines[4], "     attempt 0.3.0: rolled-back");
        assert_eq!(lines[5], "     waits: жду волну 0");
        assert_eq!(lines[6], "nodes:");
        assert!(lines[7].starts_with("  ") && lines[7].ends_with("waits"), "{text}");
        assert!(lines[8].starts_with("    1  d1337* "), "{text}");
        assert!(lines[8].contains("0.2.1 "), "{text}");
        assert!(lines[8].contains("0.3.0: rolled-back"), "{text}");
        assert!(lines[8].contains("жду волну 0"), "{text}");
        assert!(lines[8].ends_with("[отстала]  [провал]"), "{text}");
        assert!(lines[9].starts_with("    2  vps2 "), "{text}");
        assert!(lines[9].contains("0.3.0: healthy"), "{text}");
        assert!(!lines[9].contains('['), "{text}");
        assert!(lines[10].starts_with("    5  laptop "), "{text}");
        assert!(lines[10].contains("legacy (<0.3.0)"), "{text}");
        assert!(lines[10].ends_with("[отстала]"), "{text}");
        assert!(!lines[10].contains("провал"), "{text}");
        assert_eq!(lines[11], "latest 0.3.0, отстали 2, провалов 1");
        assert!(text.ends_with('\n'));
        assert!(lines.iter().all(|l| *l == l.trim_end()), "{text}");
    }

    #[test]
    fn release_status_offline_report_reads_local_files() {
        let cfg = NetworkConfig::bootstrap("s".into(), "n1".into());
        let dir = tmp("release-offline");
        cfg.save(&dir.join("network.toml")).unwrap();
        // (а) the daemon has not written anything yet: `load_update_state`
        // yields a fresh Idle document (the daemon's own `publish_relstat`
        // publishes the same for such a node), so the own block is Idle on
        // the running version and this node is the single self row; latest
        // is unknown, nobody is behind or failed — well-formed, no panic.
        let r = offline_release_report(&dir, &cfg);
        assert!(r.latest.is_none());
        let own = r.own.as_ref().unwrap();
        assert!(own.state == crate::release::ReleaseState::Idle);
        assert!(own.latest.is_none());
        assert_eq!(own.running.to_string(), env!("CARGO_PKG_VERSION"));
        assert_eq!(r.nodes.len(), 1);
        assert!(r.nodes[0].is_self);
        assert_eq!(r.nodes[0].version, env!("CARGO_PKG_VERSION"));
        assert_eq!((r.behind_count, r.failed_count), (0, 0));
        // (б) a state file exists: own block is Idle on the running version
        // and this node is the single self row; nothing is behind or failed.
        crate::release::save_update_state(&dir, &crate::release::UpdateState::new(0)).unwrap();
        let r = offline_release_report(&dir, &cfg);
        let own = r.own.as_ref().unwrap();
        assert!(own.state == crate::release::ReleaseState::Idle);
        assert_eq!(own.running.to_string(), env!("CARGO_PKG_VERSION"));
        assert_eq!(r.nodes.len(), 1);
        assert!(r.nodes[0].is_self);
        assert_eq!(r.nodes[0].version, env!("CARGO_PKG_VERSION"));
        assert_eq!((r.behind_count, r.failed_count), (0, 0));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn release_status_cli_offline_path_is_ok() {
        // Port 1: instant connection refusal (as in the status test above),
        // so the command takes its offline path — and must still exit 0
        // (DECISIONS §8: exit code is 0 always, a dead daemon is not an error).
        let mut cfg = NetworkConfig::bootstrap("s".into(), "n1".into());
        cfg.net.listen_port = 1;
        let dir = tmp("release-cli-offline");
        cfg.save(&dir.join("network.toml")).unwrap();
        assert!(
            release_status(dir.to_str().unwrap()).await.is_ok(),
            "without a daemon the command must succeed via the offline report"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn release_status_row_shows_clarified_legacy_version() {
        // A legacy node (no relstat) whose version was clarified elsewhere
        // shows "0.2.0 (legacy)" instead of the generic placeholder and is
        // behind latest; no own block here at all.
        let latest = v("0.3.0");
        let report = crate::release::build_release_report(
            &[(5, "laptop".to_string())],
            1,
            None,
            &[],
            Some(&latest),
            &HashMap::from([(5, "0.2.0".to_string())]),
        );
        let text = format_release_status(&report, "x");
        let lines = text.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(), 6, "{text}");
        assert!(lines[1].starts_with("own: (нет данных"));
        assert_eq!(lines[2], "nodes:");
        assert!(lines[4].starts_with("    5  laptop "), "{lines:?}");
        assert!(lines[4].contains("0.2.0 (legacy)"), "{lines:?}");
        assert!(lines[4].ends_with("[отстала]"), "{lines:?}");
        assert_eq!(lines[5], "latest 0.3.0, отстали 1, провалов 0");
    }

    // ---------- Stage 9-2: release commands over the CLI functions ----------

    /// A restart runner that never runs `systemctl` (as in transport.rs
    /// tests): a loop started by a test must not touch a real unit.
    fn noop_restart_runner() -> crate::release::RestartRunner {
        std::sync::Arc::new(|_unit: String| {
            Box::pin(async { anyhow::Ok(()) }) as std::pin::Pin<
                Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send>,
            >
        })
    }

    /// A node whose API listens on the very port written into its
    /// `network.toml` (a CLI function dials `127.0.0.1:<listen_port>`), with
    /// a persist path: `update.toml` lands next to `network.toml`, and
    /// `persist()` rewrites `network.toml` the way a gossip round does.
    async fn spawn_update_api_dir(
        tag: &str,
    ) -> (Arc<transport::NodeState>, std::path::PathBuf) {
        let mut cfg = NetworkConfig::bootstrap("test-secret".into(), "n1".into());
        cfg.self_id = 1;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        cfg.net.listen_port = l.local_addr().unwrap().port();
        cfg.recompute_hash();
        let dir = tmp(tag);
        let path = dir.join("network.toml");
        cfg.save(&path).unwrap();
        let state = Arc::new(transport::NodeState::with_persist(cfg, path));
        let s = state.clone();
        tokio::spawn(async move { axum::serve(l, transport::router(s)).await.unwrap() });
        (state, dir)
    }

    /// The same node plus a LIVE update loop (ticks an hour apart, no legacy
    /// probes, no real restarts). The caller aborts the handle and removes
    /// the dir.
    async fn spawn_update_api_dir_with_loop(
        tag: &str,
    ) -> (
        Arc<transport::NodeState>,
        std::path::PathBuf,
        tokio::task::JoinHandle<()>,
    ) {
        let (state, dir) = spawn_update_api_dir(tag).await;
        let opts = crate::release::UpdateLoopOptions {
            tick_secs: 3600,
            jitter_max_secs: 0,
            peers: std::sync::Arc::new(|| Vec::<crate::release::PeerRelstat>::new()),
            restart_env: crate::release::RestartEnv::default(),
            restart: noop_restart_runner(),
            legacy_probe: false,
        };
        let handle = crate::release::spawn_update_loop(state.clone(), opts);
        (state, dir, handle)
    }

    #[test]
    fn update_policy_line_renders_mode_and_pin() {
        let mut cfg = crate::release::UpdateConfig::default();
        cfg.mode = crate::release::UpdateMode::Manual;
        assert_eq!(format_update_policy(&cfg), "mode manual, pin нет");
        cfg.pin = Some(v("0.3.0"));
        assert_eq!(format_update_policy(&cfg), "mode manual, pin 0.3.0");
        cfg.mode = crate::release::UpdateMode::Staged;
        assert_eq!(format_update_policy(&cfg), "mode staged, pin 0.3.0");
    }

    #[test]
    fn command_outcome_text_has_one_line_or_a_manual_restart_hint() {
        let out = crate::release::CommandOutcome {
            state: crate::release::ReleaseState::Idle,
            target: None,
            reason: "nothing is blocked".to_string(),
            blocked: Vec::new(),
            restart_cmd: None,
        };
        assert_eq!(
            format_command_outcome("unblock", &v("0.3.0"), &out),
            "unblock 0.3.0: state idle, target -, blocked [] — nothing is blocked"
        );
        let out = crate::release::CommandOutcome {
            target: Some(v("0.3.0")),
            blocked: vec![v("0.2.0"), v("0.2.1")],
            restart_cmd: Some("systemctl --user restart echoeye".to_string()),
            ..out
        };
        assert_eq!(
            format_command_outcome("apply", &v("0.3.0"), &out),
            "apply 0.3.0: state idle, target 0.3.0, blocked [0.2.0, 0.2.1] — nothing is blocked\n\
             нода не может перезапуститься сама — выполни: systemctl --user restart echoeye"
        );
    }

    #[test]
    fn update_mode_parser_accepts_three_modes_and_rejects_off() {
        assert_eq!(parse_update_mode("auto").unwrap(), crate::release::UpdateMode::Auto);
        assert_eq!(parse_update_mode(" staged ").unwrap(), crate::release::UpdateMode::Staged);
        assert_eq!(parse_update_mode("manual").unwrap(), crate::release::UpdateMode::Manual);
        let err = parse_update_mode("off").unwrap_err();
        assert!(format!("{err:#}").contains("неизвестный режим"), "{err:#}");
    }

    #[tokio::test]
    async fn release_pin_cli_argument_rules() {
        // Neither a version nor --clear, or both, or a non-version: refused
        // BEFORE any network I/O — the dir does not even exist.
        let dir = std::env::temp_dir().join("em-rel-pin-rules-does-not-exist");
        let dir = dir.to_str().unwrap();
        let err = release_pin(dir, None, false).await.unwrap_err();
        assert!(format!("{err:#}").contains("--clear"), "{err:#}");
        let err = release_pin(dir, Some("0.3.0"), true).await.unwrap_err();
        assert!(format!("{err:#}").contains("не оба сразу"), "{err:#}");
        let err = release_pin(dir, Some("0.x"), false).await.unwrap_err();
        assert!(format!("{err:#}").contains("не похоже на версию"), "{err:#}");
    }

    /// DECISIONS §9, the stage-9 half of the stage-7 criterion: the CLI
    /// `release mode manual` reaches the daemon, `update.toml` appears next
    /// to `network.toml`, and a persist (what a gossip round does) leaves
    /// `network.toml` byte-for-byte what it was.
    #[tokio::test]
    async fn release_mode_cli_writes_update_toml_and_keeps_network_toml_intact() {
        let (state, dir) = spawn_update_api_dir("rel-mode").await;
        let network = dir.join("network.toml");
        let before = std::fs::read(&network).unwrap();
        let dir_s = dir.to_str().unwrap();

        // The default is `manual`: leave and come back, both through the CLI.
        release_mode(dir_s, "auto").await.expect("daemon accepts auto");
        assert_eq!(state.update_config().mode, crate::release::UpdateMode::Auto);
        let saved = release_mode(dir_s, "manual").await.expect("daemon accepts manual");
        assert_eq!(saved.mode, crate::release::UpdateMode::Manual);

        let update = crate::release::update_config_path(&dir);
        assert!(update.is_file(), "update.toml must appear next to network.toml");
        assert_eq!(
            crate::release::load_update_config(&dir).config.mode,
            crate::release::UpdateMode::Manual
        );
        let update_before = std::fs::read(&update).unwrap();

        state.persist();
        assert_eq!(
            std::fs::read(&network).unwrap(),
            before,
            "network.toml must stay byte-identical"
        );
        assert_eq!(
            std::fs::read(&update).unwrap(),
            update_before,
            "persist must not rewrite update.toml"
        );
        assert_eq!(state.update_config().mode, crate::release::UpdateMode::Manual);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn release_pin_cli_sets_and_clears_through_the_daemon() {
        let (state, dir) = spawn_update_api_dir("rel-pin").await;
        let dir_s = dir.to_str().unwrap();
        let saved = release_pin(dir_s, Some("0.3.0"), false).await.expect("daemon accepts the pin");
        assert_eq!(saved.pin, Some(v("0.3.0")));
        assert_eq!(state.update_config().pin, Some(v("0.3.0")));
        assert_eq!(crate::release::load_update_config(&dir).config.pin, Some(v("0.3.0")));
        let saved = release_pin(dir_s, None, true).await.expect("daemon accepts the clear");
        assert_eq!(saved.pin, None);
        assert_eq!(state.update_config().pin, None);
        assert_eq!(crate::release::load_update_config(&dir).config.pin, None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn release_unblock_cli_reaches_the_live_loop() {
        let (_state, dir, loop_handle) = spawn_update_api_dir_with_loop("rel-unblock").await;
        let out = release_unblock(dir.to_str().unwrap(), "0.3.0").await.expect("the loop answers");
        assert_eq!(out.state, crate::release::ReleaseState::Idle);
        assert!(!out.blocked.contains(&v("0.3.0")));
        assert_eq!(out.restart_cmd, None, "unblock never restarts the node");
        loop_handle.abort();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn release_apply_cli_surfaces_the_daemon_refusal() {
        // A live loop with nothing staged refuses: the daemon's own reason
        // reaches the operator together with the status code.
        let (_state, dir, loop_handle) = spawn_update_api_dir_with_loop("rel-apply").await;
        let err = release_apply(dir.to_str().unwrap(), "0.3.0").await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.starts_with("release apply: демон на 127.0.0.1:"), "{msg}");
        assert!(msg.contains("409"), "{msg}");
        assert!(msg.contains("не выполнил команду"), "{msg}");
        loop_handle.abort();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn release_commands_cli_fail_without_daemon() {
        // Nobody listens on a privileged port: every command fails and
        // names the daemon it could not reach — no silent "ok".
        let mut cfg = NetworkConfig::bootstrap("s".into(), "n1".into());
        cfg.net.listen_port = 1;
        let dir = tmp("rel-nodead");
        cfg.save(&dir.join("network.toml")).unwrap();
        let dir = dir.to_str().unwrap();
        let e = release_mode(dir, "manual").await.unwrap_err();
        assert!(
            format!("{e:#}").starts_with("release mode: демон на 127.0.0.1:1 не выполнил команду"),
            "{e:#}"
        );
        let e = release_pin(dir, Some("0.3.0"), false).await.unwrap_err();
        assert!(
            format!("{e:#}").starts_with("release pin: демон на 127.0.0.1:1 не выполнил команду"),
            "{e:#}"
        );
        let e = release_apply(dir, "0.3.0").await.unwrap_err();
        assert!(
            format!("{e:#}").starts_with("release apply: демон на 127.0.0.1:1 не выполнил команду"),
            "{e:#}"
        );
        let e = release_unblock(dir, "0.3.0").await.unwrap_err();
        assert!(
            format!("{e:#}").starts_with("release unblock: демон на 127.0.0.1:1 не выполнил команду"),
            "{e:#}"
        );
    }

    // ---------- Stage 10a-3: release keygen and publish ----------

    /// A stand-in for the built binary: `--version` prints what `publish`
    /// expects — `echoeye <version>`.
    fn fake_artifact(dir: &std::path::Path, version: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(format!("echoeye-{version}"));
        std::fs::write(&path, format!("#!/bin/sh\nprintf 'echoeye {version}\\n'\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// `release publish` arguments for a test: the node directory, the
    /// artifact, an explicit key, this binary's target, no tag check.
    fn publish_args(
        dir: &std::path::Path,
        artifact: &std::path::Path,
        key: &std::path::Path,
    ) -> ReleasePublishArgs {
        ReleasePublishArgs {
            dir: dir.to_str().unwrap().to_string(),
            artifact: artifact.to_str().unwrap().to_string(),
            key: Some(key.to_str().unwrap().to_string()),
            target: None,
            skip_tag_check: true,
        }
    }

    #[test]
    fn release_keygen_writes_a_private_key_once() {
        let dir = tmp("rel-keygen");
        let key = dir.join("nested/release.key");
        let pubkey = release_keygen_to(&key).expect("the key is written");
        assert_eq!(pubkey.len(), 64, "the public key is 64 hex chars");
        assert!(pubkey.chars().all(|c| c.is_ascii_hexdigit()), "{pubkey}");
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let seed = std::fs::read_to_string(&key).unwrap();
        assert_eq!(seed.trim().len(), 64, "the file holds the 64-hex seed and nothing else");
        assert_ne!(seed.trim(), pubkey, "the seed is not the public key");
        let loaded = crate::release::load_release_key(&key).expect("the file loads");
        assert_eq!(hex::encode(loaded.verifying_key().to_bytes()), pubkey);
        let err = release_keygen_to(&key).unwrap_err();
        assert!(format!("{err:#}").contains("refusing to overwrite"), "{err:#}");
        assert_eq!(
            std::fs::read_to_string(&key).unwrap(),
            seed,
            "the existing key is untouched"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn artifact_version_is_the_last_token_of_the_artifact_output() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmp("rel-artver");
        let ok = fake_artifact(&dir, "0.2.0");
        assert_eq!(artifact_version(&ok).unwrap(), "0.2.0");
        let silent = dir.join("echoeye-silent");
        std::fs::write(&silent, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&silent, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(artifact_version(&silent).is_err(), "empty output is not a version");
        let failing = dir.join("echoeye-failing");
        std::fs::write(&failing, "#!/bin/sh\necho boom\nexit 3\n").unwrap();
        std::fs::set_permissions(&failing, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = artifact_version(&failing).unwrap_err();
        assert!(format!("{err:#}").contains("завершился с"), "{err:#}");
        assert!(artifact_version(&dir.join("echoeye-missing")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn release_checkout_check_wants_tag_version_on_a_clean_tree() {
        let dir = tmp("rel-checkout");
        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(args)
                .output()
                .expect("git runs")
                .status
                .success()
        };
        if !git(&["--version"]) {
            eprintln!("git is not available: skipped");
            return;
        }
        let err = release_checkout_check(&dir, "0.2.0").unwrap_err();
        assert!(format!("{err:#}").contains("git describe"), "{err:#}");
        assert!(git(&["init", "-q"]), "git init");
        assert!(
            git(&[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.invalid",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "init",
                "--no-gpg-sign"
            ]),
            "git commit"
        );
        assert!(git(&["tag", "v0.2.0"]), "git tag");
        release_checkout_check(&dir, "0.2.0").expect("HEAD is exactly v0.2.0 on a clean tree");
        let err = release_checkout_check(&dir, "9.9.9").unwrap_err();
        assert!(format!("{err:#}").contains("v9.9.9"), "{err:#}");
        std::fs::write(dir.join("dirty.txt"), "x").unwrap();
        let err = release_checkout_check(&dir, "0.2.0").unwrap_err();
        assert!(format!("{err:#}").contains("dirty.txt"), "{err:#}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn release_publish_refuses_an_artifact_of_another_version() {
        let dir = tmp("rel-pub-ver");
        let side = tmp("rel-pub-ver-side");
        let key = side.join("release.key");
        release_keygen_to(&key).unwrap();
        let artifact = fake_artifact(&side, "0.0.1");
        let args = publish_args(&dir, &artifact, &key);
        let err = release_publish(&args).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("сообщает версию \"0.0.1\""), "{msg}");
        assert!(!dir.join("releases").exists(), "nothing is seeded on a refusal");
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::remove_dir_all(&side).unwrap();
    }

    #[tokio::test]
    async fn release_publish_seeds_the_file_and_announces_to_the_seed_daemon() {
        let (state, dir) = spawn_update_api_dir("rel-pub-ok").await;
        let side = tmp("rel-pub-ok-side");
        let key_path = side.join("release.key");
        release_keygen_to(&key_path).unwrap();
        let key = crate::release::load_release_key(&key_path).unwrap();
        state.set_release_pubkey(Some(key.verifying_key()));
        let artifact = fake_artifact(&side, env!("CARGO_PKG_VERSION"));
        let args = publish_args(&dir, &artifact, &key_path);

        let first = release_publish(&args).await.expect("the seed daemon takes the release");
        assert!(!first.same, "the first announce is new");
        assert_eq!(first.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(first.key_id, crate::release::key_id(&key.verifying_key()));
        let seeded = dir.join("releases").join(env!("CARGO_PKG_VERSION")).join("echoeye");
        assert_eq!(first.file, seeded);
        assert_eq!(std::fs::read(&seeded).unwrap(), std::fs::read(&artifact).unwrap());
        use std::os::unix::fs::PermissionsExt;
        assert_ne!(
            std::fs::metadata(&seeded).unwrap().permissions().mode() & 0o111,
            0,
            "the seeded copy is executable"
        );
        {
            let held = state.release.read().unwrap();
            let held = held.as_ref().expect("the node holds the announce");
            let manifest =
                crate::release::verify_manifest(&held.payload, &held.sig, Some(&key.verifying_key()))
                    .expect("the held envelope verifies under the release key");
            assert_eq!(manifest.version, env!("CARGO_PKG_VERSION"));
            assert_eq!(manifest.artifacts[0].target, crate::release::current_target());
            assert_eq!(manifest.artifacts[0].min_runner, RELEASE_MIN_RUNNER);
            assert_eq!(manifest.artifacts[0].sha256, first.sha256);
        }
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::remove_dir_all(&side).unwrap();
    }

    #[tokio::test]
    async fn release_publish_leaves_the_seeded_file_when_the_daemon_refuses() {
        // A dev build has no baked key: the daemon answers 503. The local
        // half is done by then — the file stays, the command fails and names
        // the daemon and the status.
        let (_state, dir) = spawn_update_api_dir("rel-pub-nokey").await;
        let side = tmp("rel-pub-nokey-side");
        let key = side.join("release.key");
        release_keygen_to(&key).unwrap();
        let artifact = fake_artifact(&side, env!("CARGO_PKG_VERSION"));
        let args = publish_args(&dir, &artifact, &key);
        let err = release_publish(&args).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.starts_with("release publish: демон на 127.0.0.1:"), "{msg}");
        assert!(msg.contains("503"), "{msg}");
        assert!(dir.join("releases").join(env!("CARGO_PKG_VERSION")).join("echoeye").is_file());
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::remove_dir_all(&side).unwrap();
    }
}
