//! Inter-node HTTP transport with HMAC-token auth and topology gossip.
//! Every request carries `X-Em-Token` (current 30s-period HMAC) and `X-Em-Node` (self id).
//! NB: "Em" in these header names is a historical abbreviation of the project's
//! former name (the crate was renamed to Echoeye on 2026-11-14). The headers are
//! the live wire protocol shared with nodes running older binaries — do NOT
//! rename them without protocol versioning.
//! Middleware rejects anything whose token doesn't verify against the shared network secret.
//!
//! M2.2: gossip is a real exchange — the peer replies with its own snapshot,
//! both sides merge. Latency (RTT) is measured per round and stored on edges.
//!
//! M2.4: conflict-resolve by revision + admin hash. Admin content = revision +
//! nodes + edges (latency-free, order-independent). Forks at the same revision
//! converge deterministically to the larger admin hash. Merges persist to disk.
//!
//! M3.3: gossip messages also carry site probe results (runtime-only state,
//! never persisted, never hashed). Probe merge is a commutative union with
//! last-write-wins per (check_id, node_id) — see merge_probes.

// Items wired for later milestones (M2.5 elections read VerifiedNode) are exercised by tests only.
#![allow(dead_code)]

use crate::channels::{ChannelState, DeliveryChannel};
use crate::checks::SiteProbe;
use crate::config::{admin_hash, EdgeEntry, NetworkConfig, NodeEntry};
use crate::crypto;
use crate::sitereport::ProbeTable;
use axum::{
    extract::{Request, State},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Instant;

// ---------- shared node state ----------

pub struct NodeState {
    /// Working view of the network config; mutated by gossip merges and
    /// latency measurements.
    pub cfg: Arc<RwLock<NetworkConfig>>,
    /// Where merged configs are persisted (network.toml); None in tests.
    pub persist_path: Option<std::path::PathBuf>,
    /// M3.3: gossip-shared site probe results, latest per (check_id, node_id).
    /// Runtime-only state: never persisted, never part of admin_hash.
    pub probes: Arc<RwLock<ProbeTable>>,
    /// M2.5: liveness evidence — node_id -> unix ms of the last successful
    /// direct gossip with that node (self seeded at boot). Replicated via
    /// `GossipMessage::seen`, max-merged. Runtime-only, never persisted.
    pub evidence: Arc<RwLock<crate::elector::Evidence>>,
    /// M2.5: last computed parent (id), for health/status/redirect.
    pub parent: RwLock<Option<u32>>,
    /// M3.6: last observed systemd unit liveness on THIS node (filled by
    /// the daemon's unit monitor loop). Runtime-only state: never
    /// persisted, never part of admin_hash, ignored by peers on merge.
    pub units: Arc<RwLock<Vec<crate::selfstats::UnitStatus>>>,
    /// M3.2: directed SSH-availability matrix, latest per (from, to).
    /// Runtime-only state: never persisted, never part of admin_hash;
    /// merged LWW on `measured_at` (see sshmatrix::merge_ssh_probes).
    pub ssh_matrix: Arc<RwLock<crate::sshmatrix::SshMatrix>>,
    /// M3.5: local docker container snapshots, latest per node id.
    /// Runtime-only state: never persisted, never part of admin_hash;
    /// merged LWW on `measured_at` (see docker::merge_docker_probes).
    pub docker: Arc<RwLock<crate::docker::DockerTable>>,
    /// M4.4: network delivery-channel state (first channel: ntfy push),
    /// replicated through gossip with strictly-forward version merge
    /// (see channels::merge_channel). Runtime-only like probes, but
    /// additionally cached to `channel.json` next to network.toml
    /// (persist_path parent) whenever the version advances — the cache
    /// survives a cold reboot of the whole mesh, gossip alone would
    /// not (the parent is runtime-only too).
    pub channels: Arc<RwLock<ChannelState>>,
    /// Binary releases (stage 3): the last verified release announce — the
    /// signed envelope `{payload, sig}`, never a parsed manifest — replicated
    /// through gossip with a strictly-forward semver merge (see
    /// release::merge_release). Same lifecycle as `channels`: runtime-only in
    /// memory, cached to `release.json` next to network.toml (persist_path
    /// parent) whenever the version advances, reloaded at cold start.
    /// `None` = this node knows no release (field stays off the wire).
    pub release: Arc<RwLock<Option<crate::release::ReleaseAnnounce>>>,
    /// The key incoming releases are verified against: the baked-in
    /// `ECHOEYE_RELEASE_PUBKEY`; `None` in dev/test builds = fail-closed,
    /// nothing is accepted or cached. Tests swap it via `set_release_pubkey`
    /// only (cfg(test)); production never changes it after construction.
    pub release_pubkey: Arc<RwLock<Option<ed25519_dalek::VerifyingKey>>>,
    /// M2.6: SSH fallback tunnel manager (tokio Mutex — building a tunnel
    /// is async). None when `node.key` is absent/unusable (tests, plain
    /// status runs): no node gets a tunnel, behavior is M2.5-identical.
    pub tunnels: tokio::sync::Mutex<Option<crate::tunnel::TunnelManager>>,
    /// M3.7: event recorder for confirmed state transitions of THIS
    /// node's own observations (sites, ssh pairs, peer liveness, units).
    /// Pure memory until `enable_events_log` attaches the JSONL sink —
    /// the daemon does that in `cli::run`, tests stay file-free by
    /// default. std Mutex on purpose: `observe` is synchronous and quick,
    /// callers must never hold the guard across an await (clippy agrees).
    pub events: Arc<std::sync::Mutex<crate::events::EventRecorder>>,
    /// Binary releases (stage 6b-2): number of gossip rounds since load in
    /// which at least one peer answered (`ok > 0`); the gossip loop
    /// increments it after every such round. Read by the daemon's health
    /// gate (`release::run_health_gate` through a `GossipProbe` closure
    /// built in `cli::run`: the counter is above its start-time base).
    /// Runtime-only state: never persisted, never part of admin_hash.
    pub gossip_ok_rounds: std::sync::atomic::AtomicU64,
    /// Binary releases (stage 7a): the local update settings of THIS node,
    /// the in-memory copy of `<dir>/update.toml` (persist_path parent).
    /// Loaded by `cli::run` at start and changed by
    /// `POST /api/release/mode` / `/api/release/pin`, which write the file
    /// FIRST and swap this copy only after that. Runtime-only: never
    /// written into network.toml, never part of admin_hash, never sent in
    /// gossip (not added to the gossip reply either).
    pub update_config: Arc<RwLock<crate::release::UpdateConfig>>,
    /// Binary releases (stage 7b-2): the sending end of the update loop's
    /// command channel — `release apply` / `release unblock` (stage 9
    /// routes) reach the loop through it. `None` until
    /// `spawn_update_loop` publishes its sender; [`NodeState::update_commands`]
    /// hands out a closed handle then (every call is an `Err`). Runtime-only.
    pub update_commands: Arc<RwLock<Option<crate::release::UpdateCommands>>>,
    /// Binary releases (stage 8a, DECISIONS §8): own `relstat` for the gossip
    /// snapshot — what THIS node runs, has verified on disk and why it
    /// waits. Published ONLY by the update loop (`UpdateLoop::publish_relstat`
    /// at start, after every tick and after every command); `snapshot_msg`
    /// just reads it, so no disk I/O happens per gossip round. `None` = not
    /// published (no persist dir, a read error) → the key is absent on the
    /// wire, as on a legacy node. Runtime-only.
    pub relstat: Arc<RwLock<Option<crate::release::NodeReleaseStatus>>>,
    /// Binary releases (stage 8c-1, DECISIONS §8): snapshot of THIS node's
    /// `update-state.json` (`state` / `target` / `previous` / `pending`) for
    /// the operator surfaces — the `release` block of `/api/health` and
    /// `GET /api/release/status` — so they never touch the disk. Published
    /// ONLY by the update loop, together with `relstat` (same disk read, so
    /// both are consistent). `None` = not published yet. Runtime-only.
    pub own_update: Arc<RwLock<Option<crate::release::UpdateState>>>,
    /// Binary releases (stage 8a): the neighbours' `relstat`, latest per node
    /// id — filled by BOTH receive paths (`gossip_round` and the push handler
    /// `gossip`) with the LOCAL receive time; last write wins, own id is
    /// never stored. Readers get the fresh rows only
    /// ([`NodeState::peer_relstats`]). Runtime-only.
    pub relstat_table: Arc<RwLock<std::collections::HashMap<u32, RelstatEntry>>>,
    /// Binary releases (stage 8d, DECISIONS §8): clarified versions of the
    /// LEGACY neighbours (a binary < 0.3.0 sends no `relstat`) — node id →
    /// what its `/api/health` answered and when it was asked. Filled ONLY by
    /// the update loop (at most one node per tick); `version: None` = asked,
    /// no answer (a backoff marker). Readers get the fresh rows only.
    pub legacy_versions: Arc<RwLock<std::collections::HashMap<u32, LegacyVersionEntry>>>,
}

/// How long a neighbour's `relstat` stays visible after it was heard: a row
/// older than this is dropped by [`NodeState::peer_relstats`] — a node that
/// left the mesh must not sit in the wave gate's view forever. 10 minutes =
/// many gossip rounds (one per few seconds), so a live neighbour never ages
/// out.
pub const RELSTAT_FRESH_MS: u64 = 10 * 60 * 1000;

/// Stage 8d: how long one legacy clarification (an answer OR a failed
/// ask) counts — the loop does not ask the same node again within it.
pub const LEGACY_VERSION_TTL_MS: u64 = 5 * 60 * 1000;

/// One row of [`NodeState::relstat_table`]: a neighbour's last `relstat` and
/// the LOCAL unix ms it was received at (not the peer's clock — the mesh has
/// no shared time).
#[derive(Debug, Clone)]
pub struct RelstatEntry {
    pub status: crate::release::NodeReleaseStatus,
    pub heard_at_ms: u64,
}

/// Stage 8d: one row of [`NodeState::legacy_versions`] — the `version` a
/// legacy node's `/api/health` gave (`None` = asked, none) and the LOCAL
/// unix ms of the ask.
#[derive(Debug, Clone)]
pub struct LegacyVersionEntry {
    pub version: Option<String>,
    pub at_ms: u64,
}

impl NodeState {
    pub fn new(cfg: NetworkConfig) -> Self {
        let evidence = seeded_evidence(&cfg);
        // M3.7: recorder built from the config BEFORE cfg moves into the
        // RwLock (same pattern as seeded_evidence above).
        let events = Arc::new(std::sync::Mutex::new(
            crate::events::EventRecorder::new(cfg.net.flap_fail_threshold),
        ));
        Self {
            cfg: Arc::new(RwLock::new(cfg)),
            persist_path: None,
            probes: Arc::new(RwLock::new(HashMap::new())),
            evidence: Arc::new(RwLock::new(evidence)),
            parent: RwLock::new(None),
            units: Arc::new(RwLock::new(Vec::new())),
            ssh_matrix: Arc::new(RwLock::new(HashMap::new())),
            docker: Arc::new(RwLock::new(HashMap::new())),
            channels: Arc::new(RwLock::new(ChannelState::unknown())),
            release: Arc::new(RwLock::new(None)),
            release_pubkey: Arc::new(RwLock::new(crate::release::baked_pubkey_or_none())),
            tunnels: tokio::sync::Mutex::new(None),
            events,
            gossip_ok_rounds: std::sync::atomic::AtomicU64::new(0),
            update_config: Arc::new(RwLock::new(crate::release::UpdateConfig::default())),
            update_commands: Arc::new(RwLock::new(None)),
            relstat: Arc::new(RwLock::new(None)),
            own_update: Arc::new(RwLock::new(None)),
            relstat_table: Arc::new(RwLock::new(std::collections::HashMap::new())),
            legacy_versions: Arc::new(RwLock::new(std::collections::HashMap::new())),
        }
    }

    pub fn with_persist(cfg: NetworkConfig, path: std::path::PathBuf) -> Self {
        let evidence = seeded_evidence(&cfg);
        let events = Arc::new(std::sync::Mutex::new(
            crate::events::EventRecorder::new(cfg.net.flap_fail_threshold),
        ));
        Self {
            cfg: Arc::new(RwLock::new(cfg)),
            persist_path: Some(path),
            probes: Arc::new(RwLock::new(HashMap::new())),
            evidence: Arc::new(RwLock::new(evidence)),
            parent: RwLock::new(None),
            units: Arc::new(RwLock::new(Vec::new())),
            ssh_matrix: Arc::new(RwLock::new(HashMap::new())),
            docker: Arc::new(RwLock::new(HashMap::new())),
            channels: Arc::new(RwLock::new(ChannelState::unknown())),
            release: Arc::new(RwLock::new(None)),
            release_pubkey: Arc::new(RwLock::new(crate::release::baked_pubkey_or_none())),
            tunnels: tokio::sync::Mutex::new(None),
            events,
            gossip_ok_rounds: std::sync::atomic::AtomicU64::new(0),
            update_config: Arc::new(RwLock::new(crate::release::UpdateConfig::default())),
            update_commands: Arc::new(RwLock::new(None)),
            relstat: Arc::new(RwLock::new(None)),
            own_update: Arc::new(RwLock::new(None)),
            relstat_table: Arc::new(RwLock::new(std::collections::HashMap::new())),
            legacy_versions: Arc::new(RwLock::new(std::collections::HashMap::new())),
        }
    }

    /// M3.7: attach the append-only JSONL sink for state-transition
    /// events (`logs/events.jsonl`, rotated at 10 MiB). Called by the
    /// daemon's `cli::run` right after the NodeState exists and BEFORE
    /// any monitor loop starts; tests and file-less embeddings never
    /// call it, so their recorders stay pure memory.
    pub fn enable_events_log(&self, path: std::path::PathBuf) {
        self.events.lock().unwrap().set_log(path);
    }

    /// M2.5: record a successful direct contact with `peer` (either
    /// direction). Kept per-observer wall clock; merged max-wins.
    pub fn record_seen(&self, peer: u32, at_ms: u64) {
        let mut ev = self.evidence.write().unwrap();
        let e = ev.entry(peer).or_insert(0);
        if at_ms > *e {
            *e = at_ms;
        }
    }

    /// Record one of OUR OWN probe results (from the check engine sink).
    pub fn record_own_probe(&self, probe: SiteProbe) {
        let mut t = self.probes.write().unwrap();
        t.insert((probe.check_id.clone(), probe.node_id), probe);
    }

    /// M3.6: replace the shared unit-liveness snapshot (writer: the
    /// daemon's periodic unit monitor; readers: snapshot_msg/api state).
    pub fn set_units(&self, units: Vec<crate::selfstats::UnitStatus>) {
        *self.units.write().unwrap() = units;
    }

    /// M3.2: record one of OUR OWN ssh-matrix probe results (writer: the
    /// daemon's ssh matrix loop; the table then rides along with gossip).
    pub fn record_own_ssh_probe(&self, probe: crate::sshmatrix::SshProbe) {
        let mut t = self.ssh_matrix.write().unwrap();
        t.insert((probe.from, probe.to), probe);
    }

    /// M3.5: record OUR OWN local docker snapshot (writer: the daemon's
    /// docker loop; the table then rides along with gossip).
    pub fn record_own_docker_probe(&self, probe: crate::docker::DockerProbe) {
        let mut t = self.docker.write().unwrap();
        t.insert(probe.node_id, probe);
    }

    /// M4.4: merge an inbound network channel state (strictly-forward
    /// by version, see channels::merge_channel) and, when the state
    /// advanced, refresh the `channel.json` cache next to network.toml
    /// (persist_path parent; persist_path None in tests = no file).
    /// Best-effort like persist(): cache write failure is a warn.
    /// `None` incoming (peer knows nothing / undecodable payload) is a
    /// no-op — never clears local state. Returns whether the version
    /// advanced.
    pub fn apply_channel(&self, incoming: Option<&ChannelState>) -> bool {
        let Some(incoming) = incoming else { return false };
        let mut st = self.channels.write().unwrap();
        if !crate::channels::merge_channel(&mut st, incoming) {
            return false;
        }
        if let Some(path) = &self.persist_path {
            if let Some(dir) = path.parent() {
                crate::channels::save_cache(dir, &st);
            }
        }
        // The topic is a credential: only the masked summary is logged.
        tracing::info!(
            version = st.version,
            channel = %st.summary(),
            "network channel state advanced"
        );
        true
    }

    /// Stage 10a-2: the `POST /api/release/announce` half of
    /// `apply_release` — the same verify-first merge and the same `Replace`
    /// storage, done under ONE write guard, and the merge decision is
    /// reported to the route (it answers `200` for `Replace` and `Same`
    /// only). A build without the baked key rejects everything.
    pub fn announce_release(
        &self,
        incoming: &crate::release::ReleaseAnnounce,
    ) -> (crate::release::ReleaseMerge, bool) {
        // Copy the key out and drop the read guard BEFORE taking the write
        // lock (VerifyingKey is Copy; never hold two guards here).
        let pubkey = *self.release_pubkey.read().unwrap();
        let mut local = self.release.write().unwrap();
        let decision = crate::release::merge_release(local.as_ref(), incoming, pubkey.as_ref());
        if !matches!(decision, crate::release::ReleaseMerge::Replace) {
            return (decision, false);
        }
        *local = Some(incoming.clone());
        if let Some(dir) = self.persist_path.as_deref().and_then(|p| p.parent()) {
            if let Err(e) = crate::release::save_release_cache(dir, incoming) {
                tracing::warn!(error = %e, "release cache write failed");
            }
        }
        // Already verified and parsed by merge_release; this is for the log
        // line only (the manifest carries no secrets).
        if let Ok(m) = serde_json::from_str::<crate::release::ReleaseManifest>(&incoming.payload) {
            tracing::info!(
                version = %m.version,
                key_id = %m.key_id,
                "release announce accepted"
            );
        }
        (crate::release::ReleaseMerge::Replace, true)
    }

    /// Stage 3: merge an inbound release announce — verified first, then
    /// strictly forward by semver (see release::merge_release). `Replace`
    /// stores it in `self.release` and refreshes the `release.json` cache
    /// next to network.toml (persist_path parent; persist_path None in tests
    /// = no file). `SameVersionOtherPayload` (a re-signed release under the
    /// same version) is a warn, local state kept; Reject / Lower are a no-op
    /// with a debug log, Same is a plain no-op. `None` incoming (peer has no
    /// release / undecodable field) never clears local state. Returns whether
    /// the local release advanced.
    pub fn apply_release(&self, incoming: Option<&crate::release::ReleaseAnnounce>) -> bool {
        let Some(incoming) = incoming else { return false };
        // Copy the key out and drop the read guard BEFORE taking the write
        // lock (VerifyingKey is Copy; never hold two guards here).
        let pubkey = *self.release_pubkey.read().unwrap();
        let mut local = self.release.write().unwrap();
        match crate::release::merge_release(local.as_ref(), incoming, pubkey.as_ref()) {
            crate::release::ReleaseMerge::Replace => {
                *local = Some(incoming.clone());
                if let Some(path) = &self.persist_path {
                    if let Some(dir) = path.parent() {
                        if let Err(e) = crate::release::save_release_cache(dir, incoming) {
                            tracing::warn!(error = %e, "release cache write failed");
                        }
                    }
                }
                // Already verified and parsed by merge_release; this is for
                // the log line only (the manifest carries no secrets).
                if let Ok(m) =
                    serde_json::from_str::<crate::release::ReleaseManifest>(&incoming.payload)
                {
                    tracing::info!(
                        version = %m.version,
                        key_id = %m.key_id,
                        "release announce accepted"
                    );
                }
                true
            }
            crate::release::ReleaseMerge::SameVersionOtherPayload => {
                tracing::warn!(
                    "incoming release has the same version but a different payload; keeping local"
                );
                false
            }
            crate::release::ReleaseMerge::Reject(reason) => {
                tracing::debug!(reason = %reason, "incoming release rejected");
                false
            }
            crate::release::ReleaseMerge::Lower => {
                tracing::debug!("incoming release version is lower than local; ignoring");
                false
            }
            crate::release::ReleaseMerge::Same => false,
        }
    }

    /// Tests only: the dev/test build carries no baked release key, so every
    /// incoming release would be rejected (`no release key`). Compiled into
    /// the test binary alone — in production the key is fixed at build time.
    #[cfg(test)]
    pub fn set_release_pubkey(&self, key: Option<ed25519_dalek::VerifyingKey>) {
        *self.release_pubkey.write().unwrap() = key;
    }

    /// Stage 7a: replace the in-memory update settings. The caller has
    /// already persisted them to `update.toml` (`save_update_config`) or
    /// just read them from it — memory follows the file, never the other
    /// way round.
    pub fn set_update_config(&self, cfg: crate::release::UpdateConfig) {
        *self.update_config.write().unwrap() = cfg;
    }

    /// Stage 7a: the update settings in effect on THIS node (a copy — no
    /// guard outlives this call).
    pub fn update_config(&self) -> crate::release::UpdateConfig {
        self.update_config.read().unwrap().clone()
    }

    /// Stage 7b-2: publish the update loop's command channel. Called by
    /// `spawn_update_loop` before the loop task is spawned; nothing else
    /// writes the field.
    pub fn set_update_commands(&self, cmds: crate::release::UpdateCommands) {
        *self.update_commands.write().unwrap() = Some(cmds);
    }

    /// Stage 7b-2: the handle to the update loop's commands (a copy — no
    /// guard outlives this call). No loop has published its sender → a
    /// closed handle: every call is an `Err`.
    pub fn update_commands(&self) -> crate::release::UpdateCommands {
        self.update_commands
            .read()
            .unwrap()
            .clone()
            .unwrap_or_else(crate::release::UpdateCommands::closed)
    }

    /// Stage 8a: publish own `relstat`. Written only by the update loop
    /// (`UpdateLoop::publish_relstat`, after a tick or a command); the
    /// reader is `snapshot_msg`.
    pub fn set_relstat(&self, status: crate::release::NodeReleaseStatus) {
        *self.relstat.write().unwrap() = Some(status);
    }

    /// Stage 8a: own `relstat` (a copy — no guard outlives this call).
    pub fn relstat(&self) -> Option<crate::release::NodeReleaseStatus> {
        self.relstat.read().unwrap().clone()
    }

    /// Stage 8c-1: publish the snapshot of THIS node's `update-state.json`.
    /// Written only by the update loop (`UpdateLoop::publish_relstat`, right
    /// after `set_relstat`, from the same disk read).
    pub fn set_own_update(&self, st: crate::release::UpdateState) {
        *self.own_update.write().unwrap() = Some(st);
    }

    /// Stage 8c-1: own `update-state.json` snapshot (a copy — no guard
    /// outlives this call). `None` until the update loop has published it,
    /// i.e. before the first tick after start or without a persist dir.
    pub fn own_update(&self) -> Option<crate::release::UpdateState> {
        self.own_update.read().unwrap().clone()
    }

    /// Stage 8a: store a neighbour's `relstat` — latest per node id, with the
    /// LOCAL receive time. `None` (absent or undecodable) leaves the table as
    /// it is; own id is never stored. Every arrival rewrites the row
    /// (last write wins, no counter); `true` = a row was added or changed.
    pub fn apply_relstat(
        &self,
        from: u32,
        incoming: Option<&crate::release::NodeReleaseStatus>,
    ) -> bool {
        let Some(incoming) = incoming else { return false };
        // Copy own id out and drop the read guard BEFORE the table lock
        // (never hold two guards here).
        let self_id = self.cfg.read().unwrap().self_id;
        if from == self_id {
            return false;
        }
        let mut table = self.relstat_table.write().unwrap();
        let changed = match table.get(&from) {
            Some(row) => row.status != *incoming,
            None => true,
        };
        table.insert(
            from,
            RelstatEntry {
                status: incoming.clone(),
                heard_at_ms: crate::checks::chrono_pseudo::Ts::now().unix_ms(),
            },
        );
        changed
    }

    /// Stage 8a: the fresh neighbours' `relstat` — heard not earlier than
    /// [`RELSTAT_FRESH_MS`] before `now_ms` — by node id ascending, so the
    /// wave gate's reason texts and the source order are stable.
    pub fn peer_relstats(&self, now_ms: u64) -> Vec<crate::release::PeerRelstat> {
        let table = self.relstat_table.read().unwrap();
        let mut rows: Vec<(u32, &RelstatEntry)> = Vec::new();
        for (id, row) in table.iter() {
            if now_ms.saturating_sub(row.heard_at_ms) <= RELSTAT_FRESH_MS {
                rows.push((*id, row));
            }
        }
        rows.sort_by_key(|(id, _)| *id);
        rows.iter()
            .map(|(id, row)| crate::release::PeerRelstat::new(id.to_string(), &row.status))
            .collect()
    }

    /// Stage 8d: record one clarification of node `id` (`version` = `None`
    /// when it was asked and gave none — a backoff marker); latest wins.
    pub fn set_legacy_version(&self, id: u32, version: Option<String>, at_ms: u64) {
        let mut table = self.legacy_versions.write().unwrap();
        table.insert(id, LegacyVersionEntry { version, at_ms });
    }

    /// Stage 8d: the fresh clarifications — asked not earlier than
    /// [`LEGACY_VERSION_TTL_MS`] before `now_ms` — a copy, no guard outlives
    /// the call. For the update loop's choice of the next node to ask.
    pub fn legacy_version_entries(
        &self,
        now_ms: u64,
    ) -> std::collections::HashMap<u32, LegacyVersionEntry> {
        let table = self.legacy_versions.read().unwrap();
        table
            .iter()
            .filter(|(_, row)| now_ms.saturating_sub(row.at_ms) <= LEGACY_VERSION_TTL_MS)
            .map(|(id, row)| (*id, row.clone()))
            .collect()
    }

    /// Stage 8d: the clarified versions for the release report — the fresh
    /// rows that carry a version: node id → its `version` string.
    pub fn legacy_versions(&self, now_ms: u64) -> std::collections::HashMap<u32, String> {
        self.legacy_version_entries(now_ms)
            .into_iter()
            .filter_map(|(id, row)| row.version.map(|v| (id, v)))
            .collect()
    }

    /// Atomically persist the current config view (tmp file + rename).
    /// Best-effort: persistence failure is logged, never fatal.
    pub fn persist(&self) {
        if let Some(path) = &self.persist_path {
            let snapshot = self.cfg.read().unwrap().clone();
            let tmp = path.with_extension("toml.tmp");
            match snapshot.save(&tmp) {
                Ok(()) => {
                    if let Err(e) = std::fs::rename(&tmp, path) {
                        tracing::warn!(error = %e, "config persist rename failed");
                    }
                }
                Err(e) => tracing::warn!(error = %e, "config persist save failed"),
            }
        }
    }

    /// Point-in-time copy of our topology for gossip/state replies.
    /// Includes the full probe table and ssh matrix (ours + everything
    /// learned from peers), so results propagate transitively through
    /// the mesh.
    pub fn snapshot_msg(&self) -> GossipMessage {
        let g = self.cfg.read().unwrap();
        let probes: Vec<SiteProbe> = self.probes.read().unwrap().values().cloned().collect();
        let ssh: Vec<crate::sshmatrix::SshProbe> =
            self.ssh_matrix.read().unwrap().values().cloned().collect();
        let docker: Vec<crate::docker::DockerProbe> =
            self.docker.read().unwrap().values().cloned().collect();
        let seen: Vec<SeenEntry> = self
            .evidence
            .read()
            .unwrap()
            .iter()
            .map(|(&id, &at_ms)| SeenEntry { id, at_ms })
            .collect();
        // M4.4: share the channel state once we know anything (version
        // > 0); version 0 stays off the wire (skip rule keeps empty
        // snapshots byte-identical to pre-M4.4).
        let channels = {
            let c = self.channels.read().unwrap();
            (c.version > 0).then(|| c.clone())
        };
        // Stage 3: the signed release envelope rides every snapshot once we
        // know one; None stays off the wire (skip rule), so snapshots of
        // nodes without a release are byte-identical to pre-stage-3.
        let release = self.release.read().unwrap().clone();
        // Stage 8a: own relstat is PUBLISHED by the update loop (after every
        // tick/command); here it is only read — no disk I/O per round.
        let relstat = self.relstat.read().unwrap().clone();
        GossipMessage {
            from: g.self_id,
            revision: g.revision,
            nodes: g.nodes.clone(),
            edges: g.edges.clone(),
            probes,
            ssh,
            seen,
            units: self.units.read().unwrap().clone(),
            docker,
            channels,
            release,
            relstat,
        }
    }
}

// ---------- gossip message ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GossipMessage {
    pub from: u32,
    pub revision: u64,
    pub nodes: Vec<NodeEntry>,
    pub edges: Vec<EdgeEntry>,
    /// Site probe results shared M3.3-style. `serde(default)` keeps messages
    /// from older binaries (no probes field) deserializable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub probes: Vec<SiteProbe>,
    /// M3.2: directed ssh-availability matrix rows shared through gossip,
    /// latest per (from, to). Same old-wire safety as probes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh: Vec<crate::sshmatrix::SshProbe>,
    /// M2.5 liveness evidence shared through gossip. Same old-wire safety.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seen: Vec<SeenEntry>,
    /// M3.6: THIS node's systemd unit liveness, served with `/api/state`.
    /// Local observation only: peers ignore it when merging gossip (there
    /// is nothing to merge — each node reports its own units). Same
    /// old-wire safety as probes/seen.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub units: Vec<crate::selfstats::UnitStatus>,
    /// M3.5: per-node local docker container snapshots shared through
    /// gossip, latest per node id. Same old-wire safety as probes/ssh.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub docker: Vec<crate::docker::DockerProbe>,
    /// M4.4: versioned network delivery-channel state (source of truth:
    /// the parent node). Same old-wire safety as probes/ssh/docker —
    /// old binaries ignore the field, our default for absent field is
    /// None (no-op merge). Decoded leniently: an unknown channel `kind`
    /// from a newer binary becomes None instead of failing the whole
    /// topology message (see channels::deserialize_channels_gossip).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::channels::deserialize_channels_gossip"
    )]
    pub channels: Option<ChannelState>,
    /// Binary release announce: the SIGNED envelope `{payload, sig}` from the
    /// publisher, relayed as-is — never a parsed manifest, the verifier
    /// checks the exact bytes (release.rs). Same old-wire safety as
    /// channels: old binaries ignore the field, our default for an absent
    /// field is None (no-op merge), and it is decoded leniently so an
    /// unknown shape from a newer binary becomes None instead of failing
    /// the whole topology message (see release::deserialize_release_gossip).
    /// Verification happens on merge (NodeState::apply_release), not here.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::release::deserialize_release_gossip"
    )]
    pub release: Option<crate::release::ReleaseAnnounce>,
    /// Stage 8a (DECISIONS §8): the sender's own release status — what it
    /// runs, has on disk and why it waits. Absent = a legacy node (< 0.3.0)
    /// or a node that has not published yet; decoded leniently
    /// (release::deserialize_relstat_gossip) so an unknown shape from a
    /// newer binary becomes None instead of failing the whole message.
    /// Old binaries ignore the field (no deny_unknown_fields here).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::release::deserialize_relstat_gossip"
    )]
    pub relstat: Option<crate::release::NodeReleaseStatus>,
}

/// One liveness observation: node `id` was directly reachable at `at_ms`
/// (observer wall clock). Serialized separately from the HashMap.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SeenEntry {
    pub id: u32,
    pub at_ms: u64,
}

fn seeded_evidence(cfg: &NetworkConfig) -> crate::elector::Evidence {
    let mut ev = crate::elector::Evidence::new();
    let now = crate::checks::chrono_pseudo::Ts::now().unix_ms();
    ev.insert(cfg.self_id, now);
    ev
}

/// Merge incoming liveness evidence: max per node id (commutative,
/// associative — all sides of an exchange converge in one round).
pub fn merge_seen(table: &RwLock<crate::elector::Evidence>, incoming: &[SeenEntry]) {
    let mut t = table.write().unwrap();
    for s in incoming {
        let e = t.entry(s.id).or_insert(0);
        if s.at_ms > *e {
            *e = s.at_ms;
        }
    }
}

// ---------- probe merge ----------

/// Merge incoming probe results into the shared table: union of keys,
/// latest `measured_at` wins per (check_id, node_id). On an exact timestamp
/// tie the lexicographically larger serialized probe wins, making the merge
/// fully commutative and associative (both sides of an exchange converge to
/// the identical table in one round, like the M2.4 union merge).
pub fn merge_probes(table: &RwLock<ProbeTable>, incoming: &[SiteProbe]) {
    let mut t = table.write().unwrap();
    for p in incoming {
        match t.get(&(p.check_id.clone(), p.node_id)) {
            None => {
                t.insert((p.check_id.clone(), p.node_id), p.clone());
            }
            Some(cur) => {
                let newer = p.measured_at.unix_ms() > cur.measured_at.unix_ms();
                let tie_break = p.measured_at.unix_ms() == cur.measured_at.unix_ms()
                    && serde_json::to_string(p).unwrap_or_default()
                        > serde_json::to_string(cur).unwrap_or_default();
                if newer || tie_break {
                    t.insert((p.check_id.clone(), p.node_id), p.clone());
                }
            }
        }
    }
}

// ---------- merge logic ----------

fn normalized(e: &EdgeEntry) -> EdgeEntry {
    EdgeEntry {
        a: e.a.min(e.b),
        b: e.a.max(e.b),
        latency_ms: e.latency_ms,
    }
}

fn same_edge(a: &EdgeEntry, b: &EdgeEntry) -> bool {
    let (alo, ahi) = (a.a.min(a.b), a.a.max(a.b));
    let (blo, bhi) = (b.a.min(b.b), b.a.max(b.b));
    alo == blo && ahi == bhi
}

fn ensure_self_present(g: &mut NetworkConfig) {
    if !g.nodes.iter().any(|n| n.id == g.self_id) {
        g.nodes.push(NodeEntry {
            id: g.self_id,
            name: g.self_name.clone(),
            public_key: None,
            address: None,
            ssh: None,
        });
    }
}

/// Adopt the sender's admin content wholesale, preserving locally measured
/// latencies for edges that survive the adoption.
fn adopt(g: &mut NetworkConfig, msg: &GossipMessage) {
    let local_latencies: std::collections::HashMap<(u32, u32), u64> = g
        .edges
        .iter()
        .filter_map(|e| {
            e.latency_ms
                .map(|ms| ((e.a.min(e.b), e.a.max(e.b)), ms))
        })
        .collect();
    g.nodes = msg.nodes.clone();
    g.edges = msg
        .edges
        .iter()
        .map(|e| {
            let mut e = normalized(e);
            if e.latency_ms.is_none() {
                e.latency_ms = local_latencies.get(&(e.a, e.b)).copied();
            }
            e
        })
        .collect();
    g.revision = msg.revision;
    ensure_self_present(g);
    g.recompute_hash();
}

/// Deterministic field merge for conflicting entries of the same node id:
/// missing values fill in, conflicting values resolve to the lexicographic max.
/// Fully commutative: merge(a, b) == merge(b, a), so both sides of an exchange
/// compute the identical result and converge in a single round.
fn pick_opt(a: Option<String>, b: Option<String>) -> Option<String> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

/// Field merge for `SshDial` — same commutative rules as the string fields
/// (lexicographic max per field, max for port), so both sides of an exchange
/// converge to the identical entry in one round. M2.8: the forward fields
/// follow the same rules (Option fill-in / max) individually —
/// `forward_host` and `forward_port` never force each other to be set.
fn pick_opt_u16(a: Option<u16>, b: Option<u16>) -> Option<u16> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

fn merge_ssh(local: &Option<crate::config::SshDial>, remote: &Option<crate::config::SshDial>) -> Option<crate::config::SshDial> {
    match (local, remote) {
        (Some(a), Some(b)) => Some(crate::config::SshDial {
            host: a.host.clone().max(b.host.clone()),
            user: a.user.clone().max(b.user.clone()),
            port: a.port.max(b.port),
            forward_host: pick_opt(a.forward_host.clone(), b.forward_host.clone()),
            forward_port: pick_opt_u16(a.forward_port, b.forward_port),
        }),
        (Some(x), None) | (None, Some(x)) => Some(x.clone()),
        (None, None) => None,
    }
}

fn merge_node_entry(local: &NodeEntry, remote: &NodeEntry) -> NodeEntry {
    NodeEntry {
        id: local.id,
        name: local.name.clone().max(remote.name.clone()),
        public_key: pick_opt(local.public_key.clone(), remote.public_key.clone()),
        address: pick_opt(local.address.clone(), remote.address.clone()),
        ssh: merge_ssh(&local.ssh, &remote.ssh),
    }
}

/// Union merge at equal revisions (covers both "same content, exchange
/// latencies" and "forked content, reconcile"). Commutative: nodes union by
/// id with deterministic entry merge, edges union by normalized pair, edge
/// latency keeps the local measurement and fills from the peer if missing.
fn union_merge(g: &mut NetworkConfig, msg: &GossipMessage) {
    for n in &msg.nodes {
        match g.nodes.iter_mut().find(|x| x.id == n.id) {
            Some(existing) => *existing = merge_node_entry(existing, n),
            None => g.nodes.push(n.clone()),
        }
    }
    for e in &msg.edges {
        let e = normalized(e);
        match g.edges.iter_mut().find(|x| same_edge(x, &e)) {
            Some(local) => {
                if local.latency_ms.is_none() {
                    local.latency_ms = e.latency_ms;
                }
            }
            None => g.edges.push(e),
        }
    }
    g.recompute_hash();
}

/// Merge a received gossip message into the local config view.
/// - newer revision: adopt wholesale (preserve local latencies)
/// - same revision: commutative union merge — identical result on both sides,
///   so forks converge deterministically in a single exchange round
/// - older revision: ignore (we are ahead); sender learns from our reply
pub fn merge_into(cfg: &RwLock<NetworkConfig>, msg: &GossipMessage) {
    let mut g = cfg.write().unwrap();
    if msg.revision > g.revision {
        adopt(&mut g, msg);
    } else if msg.revision == g.revision {
        let local_admin = admin_hash(g.revision, &g.nodes, &g.edges);
        let msg_admin = admin_hash(msg.revision, &msg.nodes, &msg.edges);
        if local_admin != msg_admin {
            tracing::warn!(
                local = %local_admin,
                remote = %msg_admin,
                "config fork at same revision: union-merging"
            );
        }
        union_merge(&mut g, msg);
    }
    // older revision: ignore
}

/// Record measured RTT to a peer. Latency churn does not bump the revision:
/// revision tracks admin-level topology changes only.
pub fn set_edge_latency(cfg: &RwLock<NetworkConfig>, x: u32, y: u32, ms: u64) {
    let (lo, hi) = (x.min(y), x.max(y));
    let mut g = cfg.write().unwrap();
    match g.edges.iter_mut().find(|e| e.a == lo && e.b == hi) {
        Some(e) => e.latency_ms = Some(ms),
        None => g.edges.push(EdgeEntry {
            a: lo,
            b: hi,
            latency_ms: Some(ms),
        }),
    }
    g.recompute_hash();
}

/// Binary releases (stage 6b-2): whether this node has peers a gossip round
/// can dial — the same predicates `gossip_round` filters its targets by
/// (not self, and an `address` or an `ssh` dial). The health gate's gossip
/// item is skipped when this is false: a lone node never completes a round.
pub fn has_dialable_peers(cfg: &NetworkConfig) -> bool {
    cfg.nodes
        .iter()
        .any(|n| n.id != cfg.self_id && (n.address.is_some() || n.ssh.is_some()))
}

/// One gossip pass: push our snapshot to every reachable peer, merge replies,
/// measure RTT, persist. Returns (peer_id, Some(latency_ms)) per peer, None on failure.
///
/// M2.6 fallback: when direct HTTP fails (or the peer has no `address` at
/// all — NAT child), retry through an SSH tunnel to the peer's system sshd.
/// Tunnel-mediated contact counts as liveness evidence and produces an honest
/// (higher) edge latency, so Dijkstra still prefers a direct path when one
/// exists. A failed tunnel attempt tears the tunnel down; the next round
/// retries direct HTTP first and rebuilds only if needed.
pub async fn gossip_round(state: &NodeState, client: &NodeClient) -> Vec<(u32, Option<u64>)> {
    let (self_id, listen_port, targets) = {
        let g = state.cfg.read().unwrap();
        // (peer, address, ssh-dial) — address OR ssh makes a node dialable;
        // specs are copied out so no cfg lock is held across awaits.
        let targets: Vec<(u32, Option<String>, Option<crate::config::SshDial>)> = g
            .nodes
            .iter()
            .filter(|n| n.id != g.self_id)
            .filter(|n| n.address.is_some() || n.ssh.is_some())
            .map(|n| (n.id, n.address.clone(), n.ssh.clone()))
            .collect();
        (g.self_id, g.net.listen_port, targets)
    };

    let mut out = Vec::new();
    for (peer_id, address, ssh) in targets {
        // outcome = Some((reply, rtt_ms)) on success, plus how we got there
        let mut outcome: Option<(GossipMessage, u64)> = None;
        let mut via_tunnel = false;

        // 1) direct HTTP when an address is known (always preferred)
        if let Some(addr) = address.as_deref() {
            let msg = state.snapshot_msg();
            let t0 = Instant::now();
            match client.gossip(addr, &msg).await {
                Ok(reply) => outcome = Some((reply, t0.elapsed().as_millis() as u64)),
                Err(e) => tracing::warn!(peer = peer_id, error = %e, "direct gossip failed"),
            }
        }

        // 2) SSH fallback: no address at all, or direct just failed
        if outcome.is_none() {
            if let Some(ssh) = ssh.as_ref() {
                match tunnel_endpoint(state, peer_id, ssh, listen_port).await {
                    Ok(ep) => {
                        let msg = state.snapshot_msg();
                        // RTT wraps only the request — the handshake cost
                        // is paid once per tunnel, not per gossip.
                        let t0 = Instant::now();
                        match client.gossip(&ep.to_string(), &msg).await {
                            Ok(reply) => {
                                via_tunnel = true;
                                outcome = Some((reply, t0.elapsed().as_millis() as u64));
                            }
                            Err(e) => {
                                tracing::warn!(peer = peer_id, error = %e, "gossip via ssh tunnel failed");
                                // tunnel or peer daemon unhealthy — force a
                                // rebuild next round
                                let mut guard = state.tunnels.lock().await;
                                if let Some(tm) = guard.as_mut() {
                                    tm.note_dead(peer_id);
                                }
                            }
                        }
                    }
                    Err(e) => tracing::warn!(peer = peer_id, error = %e, "ssh tunnel unavailable"),
                }
            }
        }

        match outcome {
            // Identity check: the reply must come from the node we DIALED.
            // A stale `address` (e.g. a loopback entry copied from another
            // node's config, or an entry that resolves to ourselves) can
            // land this request on a different node — merging that answer
            // would stamp fresh liveness evidence onto the intended peer id
            // and replicate it mesh-wide. Such a round counts as a miss.
            Some((reply, _)) if reply.from != peer_id => {
                tracing::warn!(
                    peer = peer_id,
                    got = reply.from,
                    "gossip reply from an unexpected node id; ignored (stale address?)"
                );
                out.push((peer_id, None));
            }
            Some((reply, ms)) => {
                merge_into(&state.cfg, &reply);
                merge_probes(&state.probes, &reply.probes);
                crate::sshmatrix::merge_ssh_probes(&state.ssh_matrix, &reply.ssh);
                crate::docker::merge_docker_probes(&state.docker, &reply.docker);
                state.apply_channel(reply.channels.as_ref());
                state.apply_release(reply.release.as_ref());
                state.apply_relstat(reply.from, reply.relstat.as_ref());
                merge_seen(&state.evidence, &reply.seen);
                state.record_seen(peer_id, crate::checks::chrono_pseudo::Ts::now().unix_ms());
                set_edge_latency(&state.cfg, self_id, peer_id, ms);
                if via_tunnel {
                    tracing::info!(peer = peer_id, latency_ms = ms, "gossip ok (ssh tunnel)");
                } else {
                    tracing::debug!(peer = peer_id, latency_ms = ms, "gossip ok");
                }
                out.push((peer_id, Some(ms)));
            }
            None => out.push((peer_id, None)),
        }
    }
    state.persist();
    out
}

/// The daemon's gossip + election loop (M2.7: extracted from `cli::run`
/// so the integration test drives the exact production code path).
/// Every `net.gossip_interval_secs` it push-pulls a snapshot with all
/// reachable peers, then recomputes the deterministic parent; a desired
/// change is acted on only after it held for `ELECT_STABILITY`
/// consecutive rounds (flap guard). The dead threshold scales with the
/// interval (`elector::t_dead_for`) so a fast test mesh behaves like a
/// slow production one. Aborting the returned task stops the node's
/// gossiping — peers notice through the evidence table.
pub fn spawn_gossip_loop(state: Arc<NodeState>) -> tokio::task::JoinHandle<()> {
    let (interval, self_id, secret) = {
        let g = state.cfg.read().unwrap();
        (
            g.net.gossip_interval_secs.max(1),
            g.self_id,
            g.auth.network_secret.clone(),
        )
    };
    let t_dead_ms = crate::elector::t_dead_for(interval);
    // M6-e: the quiet list is read once, like the interval and the secret.
    let quiet: Arc<[u32]> = state.cfg.read().unwrap().net.quiet_nodes.clone().into();
    tokio::spawn(async move {
        let secret: Arc<str> = secret.as_str().into();
        let client = NodeClient::new(secret, self_id);
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(interval));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // M2.5: deterministic parent election after each round; act on a
        // change only once the desired parent held for ELECT_STABILITY rounds.
        let mut gate = crate::elector::StabilityGate::new();
        loop {
            tick.tick().await;
            let results = gossip_round(&state, &client).await;
            let ok = results.iter().filter(|(_, l)| l.is_some()).count();
            tracing::debug!(peers = results.len(), ok, "gossip round done");
            // Binary releases (stage 6b-2): a round with at least one
            // answering peer is what the health gate's gossip item waits for.
            if ok > 0 {
                state
                    .gossip_ok_rounds
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            let now_ms = crate::checks::chrono_pseudo::Ts::now().unix_ms();
            // M3.7: fold peer liveness into the event recorder — this
            // node's OWN view, one observation per known peer per round.
            // Snapshots (node ids, evidence copy) are taken and dropped
            // BEFORE the events lock: one lock at a time, never nested,
            // never across an await. Uses the same evidence and the same
            // dead threshold as the elector below, so an emitted
            // "node:N down" means exactly "N stopped being electable by
            // my view". Peers with no evidence record stay silent (never
            // contacted is not "dead"), self is never observed.
            {
                let node_ids: Vec<u32> = {
                    let g = state.cfg.read().unwrap();
                    g.nodes.iter().map(|n| n.id).collect()
                };
                let evidence = state.evidence.read().unwrap().clone();
                let mut recorder = state.events.lock().unwrap();
                crate::events::observe_liveness_except(
                    &mut recorder,
                    self_id,
                    &node_ids,
                    &evidence,
                    now_ms,
                    t_dead_ms,
                    &quiet,
                );
            }
            let desired = {
                let g = state.cfg.read().unwrap();
                let evidence = state.evidence.read().unwrap();
                crate::elector::elect(&g.nodes, &g.edges, &evidence, now_ms, t_dead_ms)
            };
            let (effective, changed) = gate.observe(desired);
            *state.parent.write().unwrap() = effective;
            if changed {
                match effective {
                    Some(p) if p == self_id => {
                        tracing::info!(parent = p, "PARENT role acquired");
                    }
                    Some(p) => {
                        tracing::info!(parent = p, "parent changed");
                    }
                    None => tracing::warn!("no parent eligible"),
                }
            }
        }
    })
}

/// Ask the node's TunnelManager for a local endpoint towards the peer,
/// building/rebuilding the tunnel when needed. `peer_http_port` is the
/// network-global `net.listen_port` — the DEFAULT forward target port,
/// overridden per-entry by `SshDial.forward_port`.
async fn tunnel_endpoint(
    state: &NodeState,
    peer: u32,
    ssh: &crate::config::SshDial,
    peer_http_port: u16,
) -> anyhow::Result<SocketAddr> {
    let spec = crate::tunnel::TunnelSpec::from_dial(ssh, peer_http_port);
    let mut guard = state.tunnels.lock().await;
    match guard.as_mut() {
        Some(tm) => tm.endpoint(peer, &spec).await,
        None => Err(anyhow::anyhow!("no tunnel manager (node.key missing?)")),
    }
}

// ---------- auth middleware ----------

#[derive(Clone, Debug)]
pub struct VerifiedNode(pub String);

pub async fn auth_middleware(
    State(state): State<Arc<NodeState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let token = req.headers().get("X-Em-Token").and_then(|v| v.to_str().ok());
    let node = req.headers().get("X-Em-Node").and_then(|v| v.to_str().ok());

    let (token, node) = match (token, node) {
        (Some(t), Some(n)) => (t, n.to_string()),
        _ => return (StatusCode::UNAUTHORIZED, "missing X-Em-Token / X-Em-Node").into_response(),
    };

    if !crypto::verify_token(state.cfg.read().unwrap().auth.network_secret.as_str(), token) {
        return (StatusCode::UNAUTHORIZED, "invalid or expired token").into_response();
    }

    req.extensions_mut().insert(VerifiedNode(node));
    next.run(req).await
}

// ---------- handlers ----------

async fn health(State(state): State<Arc<NodeState>>) -> Json<serde_json::Value> {
    // Stage 8c-1 (DECISIONS §8): own release block, built exactly like in
    // `release_report` (release.rs) — only once the update loop has published
    // a `relstat`; before that the key is absent, as on a legacy node.
    let release = state.relstat().map(|rs| {
        let upd = state
            .own_update()
            .unwrap_or_else(|| crate::release::UpdateState::new(0));
        let ann = state.release.read().unwrap().clone();
        let pubkey = *state.release_pubkey.read().unwrap();
        let latest = crate::release::latest_release_version(ann.as_ref(), pubkey.as_ref());
        let key_id = pubkey.as_ref().map(crate::release::key_id);
        crate::release::own_release_block(&rs, &upd, latest.as_ref(), key_id)
    });
    let g = state.cfg.read().unwrap();
    let parent_id = *state.parent.read().unwrap();
    let parent = parent_id.map(|pid| {
        let n = g.nodes.iter().find(|n| n.id == pid);
        json!({
            "id": pid,
            "name": n.map(|n| n.name.clone()),
            "addr": n.and_then(|n| n.address.clone()),
        })
    });
    let mut v = json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "node": g.self_name,
        "revision": g.revision,
        "parent": parent,
    });
    if let Some(block) = release {
        v["release"] = json!(block);
    }
    Json(v)
}

/// Inbound topology gossip: merge the peer's view (config, probe results,
/// liveness evidence), persist the config, reply with our own snapshot
/// (push-pull in a single round trip).
//
// Runtime state — merged, NOT persisted.
async fn gossip(
    State(state): State<Arc<NodeState>>,
    Json(msg): Json<GossipMessage>,
) -> Json<GossipMessage> {
    merge_into(&state.cfg, &msg);
    merge_probes(&state.probes, &msg.probes);
    crate::sshmatrix::merge_ssh_probes(&state.ssh_matrix, &msg.ssh);
    crate::docker::merge_docker_probes(&state.docker, &msg.docker);
    state.apply_channel(msg.channels.as_ref());
    state.apply_release(msg.release.as_ref());
    state.apply_relstat(msg.from, msg.relstat.as_ref());
    merge_seen(&state.evidence, &msg.seen);
    state.record_seen(msg.from, crate::checks::chrono_pseudo::Ts::now().unix_ms());
    state.persist();
    Json(state.snapshot_msg())
}

/// Current topology view (auth'd; used by `echoeye status`).
async fn state_handler(State(state): State<Arc<NodeState>>) -> Json<GossipMessage> {
    Json(state.snapshot_msg())
}

/// `GET /api/release/status` (stage 8c-1, auth'd): the full release status
/// report — own block, `latest` and a row per configured node — straight from
/// `NodeState`, no disk access. Stage 8d: the third argument is the
/// loop's clarified legacy versions (fresh rows only).
async fn release_status(
    State(state): State<Arc<NodeState>>,
) -> Json<crate::release::ReleaseStatusReport> {
    let now_ms = crate::checks::chrono_pseudo::Ts::now().unix_ms();
    Json(crate::release::release_report(
        &state,
        now_ms,
        &state.legacy_versions(now_ms),
    ))
}

/// M4.4: parent gate + monotonic version bump for the channel API.
/// The parent is the single source of truth for the channel table —
/// a set on a non-parent would fork versions across the mesh (see the
/// split-brain note in channels.rs), so the endpoint refuses with 409
/// instead. The bump is `current + 1` read under the same lock the
/// merge uses, so every accepted change is strictly greater than the
/// local state by construction (apply_channel's merge always applies).
fn channel_apply(
    state: &NodeState,
    channel: Option<DeliveryChannel>,
) -> Result<ChannelState, StatusCode> {
    let self_id = state.cfg.read().unwrap().self_id;
    let parent = *state.parent.read().unwrap();
    if parent != Some(self_id) {
        return Err(StatusCode::CONFLICT);
    }
    let next = ChannelState {
        version: state.channels.read().unwrap().version + 1,
        channel,
    };
    state.apply_channel(Some(&next));
    Ok(state.channels.read().unwrap().clone())
}

/// `POST /api/channel` (auth'd, parent-only): install or replace the
/// mesh-wide delivery channel. Body = DeliveryChannel JSON (the same
/// internally-tagged shape gossip carries). The next gossip round
/// spreads the new state to every node; forwarders pick it up per
/// event without restart. Reply = the resulting ChannelState.
async fn channel_set(
    State(state): State<Arc<NodeState>>,
    Json(channel): Json<DeliveryChannel>,
) -> Response {
    match channel_apply(&state, Some(channel)) {
        Ok(st) => {
            tracing::info!(version = st.version, channel = %st.summary(), "channel set via API");
            Json(st).into_response()
        }
        Err(code) => (
            code,
            "channel-set must run on the parent node (this node is not the current parent)",
        )
            .into_response(),
    }
}

/// `DELETE /api/channel` (auth'd, parent-only): alerts off for the
/// whole mesh. Sets `channel: None` at version+1 — a real "explicitly
/// cleared" state that propagates like any set (nodes with a local
/// `[ntfy]` override keep pushing, by design).
async fn channel_clear(State(state): State<Arc<NodeState>>) -> Response {
    match channel_apply(&state, None) {
        Ok(st) => {
            tracing::info!(version = st.version, "channel cleared via API");
            Json(st).into_response()
        }
        Err(code) => (
            code,
            "channel-clear must run on the parent node (this node is not the current parent)",
        )
            .into_response(),
    }
}

/// Stage 7a: both `POST /api/release/mode` and `/pin` take a JSON object;
/// `Err` carries the 400 text.
fn update_body_check(body: &serde_json::Value) -> Result<(), String> {
    if body.is_object() {
        Ok(())
    } else {
        Err("тело запроса должно быть JSON-объектом, например {\"mode\": \"staged\"}".into())
    }
}

/// Stage 7a: the `mode` of a `POST /api/release/mode` body. `off` is not a
/// v1 mode (`manual` is its replacement); anything but one of the three
/// names is a bad body.
fn update_mode_from_body(body: &serde_json::Value) -> Result<crate::release::UpdateMode, String> {
    let Some(value) = body.get("mode") else {
        return Err("mode: ключ отсутствует, ожидается {\"mode\": \"auto|staged|manual\"}".into());
    };
    let Some(name) = value.as_str() else {
        return Err(format!("mode: ожидается строка auto | staged | manual, получено {value}"));
    };
    match name {
        "auto" => Ok(crate::release::UpdateMode::Auto),
        "staged" => Ok(crate::release::UpdateMode::Staged),
        "manual" => Ok(crate::release::UpdateMode::Manual),
        other => Err(format!(
            "mode: неизвестный режим «{other}» (режима off в v1 нет), допустимы auto | staged | manual"
        )),
    }
}

/// Stage 7a: the `pin` of a `POST /api/release/pin` body: `"0.3.0"` holds
/// that version, `null` or a missing key clears the pin, anything else is
/// a bad body.
fn update_pin_from_body(body: &serde_json::Value) -> Result<Option<semver::Version>, String> {
    match body.get("pin") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => semver::Version::parse(s)
            .map(Some)
            .map_err(|e| format!("pin: «{s}» не semver-версия: {e}")),
        Some(other) => Err(format!("pin: ожидается версия-строка или null, получено {other}")),
    }
}

/// Stage 7a: install `next` as THIS node's update settings: write
/// `update.toml` next to network.toml FIRST, swap the in-memory copy only
/// after the file is on disk (a failed write keeps the previous settings in
/// memory), then log what changed. A node without a persist dir has
/// nowhere to keep the file → 503; nothing is created or changed then.
/// Sync `std::fs` through `save_update_config`, like `persist`.
fn update_config_store(
    state: &NodeState,
    next: crate::release::UpdateConfig,
) -> Result<crate::release::UpdateConfig, (StatusCode, String)> {
    let Some(dir) = state.persist_path.as_deref().and_then(|p| p.parent()) else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "у этой ноды нет каталога persist (network.toml): настройки обновления хранить некуда"
                .to_string(),
        ));
    };
    let file = crate::release::update_config_path(dir);
    if let Err(e) = crate::release::save_update_config(dir, &next) {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("не удалось записать {}: {e:#}", file.display()),
        ));
    }
    state.set_update_config(next.clone());
    tracing::info!(
        file = %file.display(),
        mode = ?next.mode,
        pin = ?next.pin,
        "update settings changed via API"
    );
    Ok(next)
}

/// `POST /api/release/mode` (auth'd, any node — the policy of THIS node,
/// not the parent's): body `{"mode": "auto" | "staged" | "manual"}`. The
/// daemon writes `update.toml`, then the in-memory copy; reply = the saved
/// `UpdateConfig`. `off` is not a v1 mode → 400.
async fn release_mode(
    State(state): State<Arc<NodeState>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let parsed = update_body_check(&body).and_then(|()| update_mode_from_body(&body));
    let mode = match parsed {
        Ok(mode) => mode,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
    };
    let next = crate::release::UpdateConfig {
        mode,
        ..state.update_config()
    };
    match update_config_store(&state, next) {
        Ok(saved) => Json(saved).into_response(),
        Err((code, msg)) => (code, msg).into_response(),
    }
}

/// `POST /api/release/pin` (auth'd, any node): body `{"pin": "0.3.0"}`
/// holds that version, `{"pin": null}` or `{}` clears the pin. Same order
/// as [`release_mode`]: file first, memory second; reply = the saved
/// `UpdateConfig`.
async fn release_pin(
    State(state): State<Arc<NodeState>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let parsed = update_body_check(&body).and_then(|()| update_pin_from_body(&body));
    let pin = match parsed {
        Ok(pin) => pin,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
    };
    let next = crate::release::UpdateConfig {
        pin,
        ..state.update_config()
    };
    match update_config_store(&state, next) {
        Ok(saved) => Json(saved).into_response(),
        Err((code, msg)) => (code, msg).into_response(),
    }
}

/// Stage 9-1: the `version` of a `POST /api/release/apply` /
/// `/api/release/unblock` body — a semver string; anything else is a bad body.
fn release_version_from_body(body: &serde_json::Value) -> Result<semver::Version, String> {
    let Some(value) = body.get("version") else {
        return Err("version: ключ отсутствует, ожидается {\"version\": \"0.3.0\"}".into());
    };
    let Some(s) = value.as_str() else {
        return Err(format!("version: ожидается строка-версия, получено {value}"));
    };
    semver::Version::parse(s).map_err(|e| format!("version: «{s}» не semver-версия: {e}"))
}

/// Stage 9-1: the loop's answer as an HTTP reply. `503` — no update loop
/// listening on this node (checked first: a send could only fail);
/// `200` — the `CommandOutcome` as JSON; `409` — the loop refused (nothing
/// staged, another version, unreadable state...) with `{"error": <reason>}`.
async fn release_command_reply(
    state: &NodeState,
    run: impl std::future::Future<Output = anyhow::Result<crate::release::CommandOutcome>>,
) -> Response {
    if state.update_commands().is_closed() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "на этой ноде не запущен update loop: команду обновления исполнить некому".to_string(),
        )
            .into_response();
    }
    match run.await {
        Ok(outcome) => Json(outcome).into_response(),
        Err(e) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": format!("{e:#}") })),
        )
            .into_response(),
    }
}

/// Stage 9-1: `POST /api/release/apply` (auth'd, any node): body
/// `{"version": "0.3.0"}` — apply a `staged` release on THIS node now
/// (`echoeye release apply <v>`); the loop runs the command at once and
/// the reply is its outcome.
async fn release_apply(
    State(state): State<Arc<NodeState>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let version = match release_version_from_body(&body) {
        Ok(v) => v,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
    };
    let cmds = state.update_commands();
    release_command_reply(&state, cmds.apply(version)).await
}

/// Stage 9-1: `POST /api/release/unblock` (auth'd, any node): body
/// `{"version": "0.3.0"}` — the version leaves THIS node's local deny-list
/// (`echoeye release unblock <v>`); idempotent, never restarts the node.
async fn release_unblock(
    State(state): State<Arc<NodeState>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let version = match release_version_from_body(&body) {
        Ok(v) => v,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
    };
    let cmds = state.update_commands();
    release_command_reply(&state, cmds.unblock(version)).await
}

/// Stage 10a-2: what the seed node's daemon answers to
/// `echoeye release publish` (`POST /api/release/announce`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnnounceReply {
    /// The envelope was accepted: it is this node's release now, and the
    /// next gossip round spreads it.
    pub ok: bool,
    /// Version of the accepted manifest.
    pub version: String,
    /// The node already held this exact envelope (byte-identical payload
    /// and signature) — accepted again, nothing changed.
    pub same: bool,
}

/// Stage 10a-2: the signed envelope of a `POST /api/release/announce` body.
/// `payload` is the publisher's canonical JSON as ONE STRING — the signature
/// covers exactly those bytes, so the daemon never re-serialises it; an
/// embedded JSON object would not round-trip byte-for-byte and is refused.
fn release_envelope_from_body(body: &serde_json::Value) -> Result<(String, String), String> {
    let (Some(payload), Some(sig)) = (body.get("payload"), body.get("sig")) else {
        return Err("payload/sig: ожидается {\"payload\": \"<json манифеста>\", \"sig\": \"<hex>\"}".into());
    };
    let Some(payload) = payload.as_str() else {
        return Err(format!("payload: ожидается строка — канонический JSON манифеста, получено {payload}"));
    };
    let Some(sig) = sig.as_str() else {
        return Err(format!("sig: ожидается hex-строка подписи, получено {sig}"));
    };
    Ok((payload.to_string(), sig.to_string()))
}

/// Stage 10a-2: `POST /api/release/announce` (auth'd; `echoeye release
/// publish` posts here on the seed node's localhost — DECISIONS §7). Body
/// `{"payload": "<canonical manifest JSON>", "sig": "<hex>"}`. In order:
/// `400` — not an envelope; `503` — no release key baked into this binary
/// (a dev build verifies nothing) or no node directory to seed into; `401`
/// — the signature does not verify against the baked key; `409` — the
/// announced file is not on disk under `releases/<v>/` byte-identical to
/// the manifest, or the node already holds a later release / another
/// payload under the same version; `200` — accepted (`same: true` when the
/// node already held this exact envelope). The file itself never travels
/// over HTTP: publish copied it next to network.toml before calling.
async fn release_announce(
    State(state): State<Arc<NodeState>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let (payload, sig) = match release_envelope_from_body(&body) {
        Ok(v) => v,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
    };
    let baked = state.release_pubkey.read().unwrap().is_some();
    if !baked {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "release pubkey is not baked into this binary: nothing can be verified here" })),
        )
            .into_response();
    }
    let Some(node_dir) = state.persist_path.as_deref().and_then(|p| p.parent()) else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "this node has no directory: nowhere to check the seeded file" })),
        )
            .into_response();
    };
    let pubkey = *state.release_pubkey.read().unwrap();
    let manifest = match crate::release::verify_manifest(&payload, &sig, pubkey.as_ref()) {
        Ok(m) => m,
        Err(e) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": format!("announce not verified: {e:#}") })),
            )
                .into_response()
        }
    };
    if let Err(e) = crate::release::check_seeded_file(node_dir, &manifest) {
        return (
            StatusCode::CONFLICT,
            Json(json!({ "error": format!("seeded file: {e:#}") })),
        )
            .into_response();
    }
    let version = manifest.version.clone();
    let incoming = crate::release::ReleaseAnnounce { payload, sig };
    let (decision, _replaced) = state.announce_release(&incoming);
    let accepted = |same: bool| {
        Json(AnnounceReply {
            ok: true,
            version: version.clone(),
            same,
        })
        .into_response()
    };
    match decision {
        crate::release::ReleaseMerge::Replace => accepted(false),
        crate::release::ReleaseMerge::Same => accepted(true),
        crate::release::ReleaseMerge::SameVersionOtherPayload => (
            StatusCode::CONFLICT,
            Json(json!({ "error": format!("release {version} is already announced with another payload") })),
        )
            .into_response(),
        crate::release::ReleaseMerge::Lower => {
            let held = state
                .release
                .read()
                .unwrap()
                .as_ref()
                .and_then(|a| serde_json::from_str::<crate::release::ReleaseManifest>(&a.payload).ok())
                .map(|m| m.version)
                .unwrap_or_else(|| "?".into());
            (
                StatusCode::CONFLICT,
                Json(json!({ "error": format!("this node already holds release {held}; {version} is not forward") })),
            )
                .into_response()
        }
        // Unreachable after the verify above (same key, same bytes) — kept
        // so the route never turns a rejection into a success.
        crate::release::ReleaseMerge::Reject(reason) => (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": format!("announce not verified: {reason}") })),
        )
            .into_response(),
    }
}

/// M2.5: unauthenticated root — point a browser at the elected parent.
/// 307 to the parent's address when known; otherwise a JSON hint with the
/// parent id/name and the next hop (NAT'd parent case).
async fn root_redirect(State(state): State<Arc<NodeState>>) -> Response {
    let parent_id = *state.parent.read().unwrap();
    let g = state.cfg.read().unwrap();
    let parent = parent_id.and_then(|pid| g.nodes.iter().find(|n| n.id == pid));
    match parent.and_then(|n| n.address.as_deref()) {
        Some(addr) => {
            let loc = if addr.starts_with("http://") || addr.starts_with("https://") {
                addr.to_string()
            } else {
                format!("http://{addr}/")
            };
            Redirect::temporary(&loc).into_response()
        }
        None => {
            let (id, name) = match parent {
                Some(n) => (json!(n.id), json!(n.name)),
                None => (serde_json::Value::Null, serde_json::Value::Null),
            };
            let next_hop = parent_id.and_then(|pid| {
                crate::routing::RoutingTable::build(g.self_id, &g.nodes, &g.edges).next_hop(pid)
            });
            Json(json!({
                "hint": "this node is not the parent",
                "parent": {"id": id, "name": name},
                "next_hop": next_hop,
            }))
            .into_response()
        }
    }
}

// ---------- client ----------

/// Strip an accidental `http(s)://` scheme from a configured address.
/// `address` is a bare `host:port` (IP or domain); a scheme-carrying value
/// pasted from a browser would produce `http://http://…` URLs below.
/// (`root_redirect` already tolerates schemes the same way.)
fn strip_scheme(addr: &str) -> &str {
    let a = addr.trim();
    let a = a.strip_prefix("https://").unwrap_or(a);
    a.strip_prefix("http://").unwrap_or(a)
}

pub struct NodeClient {
    pub http: reqwest::Client,
    /// Stage 4: a SEPARATE client for release downloads. The shared `http`
    /// has a 5 s total timeout — fine for gossip, far too short for a 7 MB
    /// binary over an ssh tunnel. Same builder, 600 s timeout (DECISIONS §7).
    pub http_slow: reqwest::Client,
    pub network_secret: Arc<str>,
    pub self_id: u32,
}

impl NodeClient {
    pub fn new(network_secret: Arc<str>, self_id: u32) -> Self {
        Self {
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(5))
                .build()
                .expect("reqwest client"),
            http_slow: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(600))
                .build()
                .expect("reqwest client"),
            network_secret,
            self_id,
        }
    }

    fn auth_headers(&self) -> reqwest::header::HeaderMap {
        let mut h = reqwest::header::HeaderMap::new();
        h.insert(
            "X-Em-Token",
            crypto::token_now(&self.network_secret)
                .parse()
                .expect("hex token is valid header value"),
        );
        h.insert(
            "X-Em-Node",
            self.self_id.to_string().parse().expect("numeric id"),
        );
        h
    }

    pub async fn health(&self, addr: &str) -> anyhow::Result<serde_json::Value> {
        let url = format!("http://{}/api/health", strip_scheme(addr));
        let resp = self.http.get(&url).headers(self.auth_headers()).send().await?;
        Ok(resp.json().await?)
    }

    pub async fn gossip(&self, addr: &str, msg: &GossipMessage) -> anyhow::Result<GossipMessage> {
        let url = format!("http://{}/api/gossip", strip_scheme(addr));
        let resp = self
            .http
            .post(&url)
            .headers(self.auth_headers())
            .json(msg)
            .send()
            .await?;
        let resp = resp.error_for_status()?;
        Ok(resp.json().await?)
    }

    pub async fn state(&self, addr: &str) -> anyhow::Result<GossipMessage> {
        let url = format!("http://{}/api/state", strip_scheme(addr));
        let resp = self.http.get(&url).headers(self.auth_headers()).send().await?;
        let resp = resp.error_for_status()?;
        Ok(resp.json().await?)
    }

    /// Stage 8c-1: the full release status report of `addr`
    /// (`GET /api/release/status`) — own block, `latest`, a row per node —
    /// for `echoeye release status` (stage 8c-2); same wire form as `state()`.
    pub async fn release_status(
        &self,
        addr: &str,
    ) -> anyhow::Result<crate::release::ReleaseStatusReport> {
        let url = format!("http://{}/api/release/status", strip_scheme(addr));
        let resp = self.http.get(&url).headers(self.auth_headers()).send().await?;
        let resp = resp.error_for_status()?;
        Ok(resp.json().await?)
    }

    /// Stage 9-1: `echoeye release mode <m>` against the daemon at `addr`
    /// (`POST /api/release/mode`); the reply is the saved `UpdateConfig`.
    pub async fn release_mode(
        &self,
        addr: &str,
        mode: crate::release::UpdateMode,
    ) -> anyhow::Result<crate::release::UpdateConfig> {
        let url = format!("http://{}/api/release/mode", strip_scheme(addr));
        let resp = self
            .http
            .post(&url)
            .headers(self.auth_headers())
            .json(&serde_json::json!({ "mode": mode }))
            .send()
            .await?;
        Self::decode_release_reply(resp, "release mode").await
    }

    /// Stage 9-1: `echoeye release pin <v>` (`Some`) / `release pin --clear`
    /// (`None`) against the daemon at `addr`; the reply is the saved config.
    pub async fn release_pin(
        &self,
        addr: &str,
        pin: Option<semver::Version>,
    ) -> anyhow::Result<crate::release::UpdateConfig> {
        let url = format!("http://{}/api/release/pin", strip_scheme(addr));
        let resp = self
            .http
            .post(&url)
            .headers(self.auth_headers())
            .json(&serde_json::json!({ "pin": pin.as_ref().map(ToString::to_string) }))
            .send()
            .await?;
        Self::decode_release_reply(resp, "release pin").await
    }

    /// Stage 9-1: `echoeye release apply <v>` (`POST /api/release/apply`):
    /// the loop's outcome; a refusal (HTTP 409) is an `Err` carrying the
    /// daemon's reason.
    pub async fn release_apply(
        &self,
        addr: &str,
        version: semver::Version,
    ) -> anyhow::Result<crate::release::CommandOutcome> {
        let url = format!("http://{}/api/release/apply", strip_scheme(addr));
        let resp = self
            .http
            .post(&url)
            .headers(self.auth_headers())
            .json(&serde_json::json!({ "version": version.to_string() }))
            .send()
            .await?;
        Self::decode_release_reply(resp, "release apply").await
    }

    /// Stage 9-1: `echoeye release unblock <v>`
    /// (`POST /api/release/unblock`): the loop's outcome.
    pub async fn release_unblock(
        &self,
        addr: &str,
        version: semver::Version,
    ) -> anyhow::Result<crate::release::CommandOutcome> {
        let url = format!("http://{}/api/release/unblock", strip_scheme(addr));
        let resp = self
            .http
            .post(&url)
            .headers(self.auth_headers())
            .json(&serde_json::json!({ "version": version.to_string() }))
            .send()
            .await?;
        Self::decode_release_reply(resp, "release unblock").await
    }

    /// Stage 10a-2: `echoeye release publish` → the seed node's daemon
    /// (`POST /api/release/announce`): the signed envelope, `payload` as the
    /// one canonical string it was signed as. The reply says whether the
    /// node took it and whether it already had it.
    pub async fn release_announce(
        &self,
        addr: &str,
        payload: &str,
        sig: &str,
    ) -> anyhow::Result<AnnounceReply> {
        let url = format!("http://{}/api/release/announce", strip_scheme(addr));
        let resp = self
            .http
            .post(&url)
            .headers(self.auth_headers())
            .json(&serde_json::json!({ "payload": payload, "sig": sig }))
            .send()
            .await?;
        Self::decode_release_reply(resp, "release announce").await
    }

    /// Stage 9-1: a release-route reply: success decodes into `T`; an error
    /// status keeps the daemon's explanation in the error text — the
    /// `error` field of a JSON body (`409`) or the whole body (`400`, `503`).
    async fn decode_release_reply<T: serde::de::DeserializeOwned>(
        resp: reqwest::Response,
        what: &str,
    ) -> anyhow::Result<T> {
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            let reason = serde_json::from_str::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_string))
                .unwrap_or(body);
            anyhow::bail!("{what}: демон ответил HTTP {status}: {reason}");
        }
        Ok(resp.json().await?)
    }

    /// M4.4: install/replace the mesh-wide delivery channel on the
    /// daemon at `addr` (parent-only endpoint; a non-parent answers
    /// 409 and the body text is surfaced in the error).
    pub async fn set_channel(
        &self,
        addr: &str,
        channel: &DeliveryChannel,
    ) -> anyhow::Result<ChannelState> {
        let url = format!("http://{}/api/channel", strip_scheme(addr));
        let resp = self
            .http
            .post(&url)
            .headers(self.auth_headers())
            .json(channel)
            .send()
            .await?;
        Self::decode_channel_reply(resp).await
    }

    /// M4.4: clear the mesh-wide delivery channel (alerts off).
    pub async fn clear_channel(&self, addr: &str) -> anyhow::Result<ChannelState> {
        let url = format!("http://{}/api/channel", strip_scheme(addr));
        let resp = self.http.delete(&url).headers(self.auth_headers()).send().await?;
        Self::decode_channel_reply(resp).await
    }

    /// Shared reply decoding for the channel API: non-2xx carries the
    /// handler's explanation text (e.g. "must run on the parent
    /// node"), success decodes into the resulting ChannelState.
    async fn decode_channel_reply(resp: reqwest::Response) -> anyhow::Result<ChannelState> {
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            anyhow::bail!("channel API rejected (HTTP {status}): {body}");
        }
        Ok(resp.json().await?)
    }

    /// Stage 4: download one artifact from ONE source. `endpoint` is
    /// `host:port` — a direct address or a local tunnel port (see
    /// `tunnel_endpoint`); `dir` is the node's persist dir (the parent of
    /// network.toml). The file lands in `<dir>/releases/<version>/<file>`
    /// via `<file>.part` + rename, mode 0755. Size and sha256 come from the
    /// manifest that was already signature-verified on merge (stage 3) —
    /// the signature is NOT re-checked here, only the bytes are.
    pub async fn fetch_release_bin(
        &self,
        endpoint: &str,
        version: &str,
        artifact: &crate::release::PlatformArtifact,
        dir: &Path,
    ) -> Result<PathBuf, FetchFail> {
        let url = format!("http://{}/api/release/bin?version={version}", strip_scheme(endpoint));
        // Strict semver before the version becomes a path component — and
        // before any request is spent on it.
        let version_dir = crate::release::release_version_dir(dir, version)
            .map_err(|e| FetchFail::Local(e.to_string()))?;
        // 2 x size: the new file plus room for the previous one.
        crate::release::ensure_free_space(dir, artifact.size.saturating_mul(2))
            .map_err(|e| FetchFail::Local(e.to_string()))?;
        let mut resp = self
            .http_slow
            .get(&url)
            .headers(self.auth_headers())
            .send()
            .await
            .map_err(|e| FetchFail::Transport(format!("{url}: {e}")))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(FetchFail::BadSource(format!("HTTP {status}")));
        }
        tokio::fs::create_dir_all(&version_dir)
            .await
            .map_err(|e| FetchFail::Local(format!("create {}: {e}", version_dir.display())))?;
        let final_path = version_dir.join(&artifact.file);
        let part_path =
            version_dir.join(format!("{}{}", artifact.file, crate::release::RELEASE_PART_SUFFIX));
        // From here on `pw` owns the .part: any error below drops it and
        // PartWriter::drop removes the file — no manual cleanup needed.
        let mut pw =
            crate::release::PartWriter::create(&part_path, artifact.size, &artifact.sha256)
                .await
                .map_err(|e| FetchFail::Local(e.to_string()))?;
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| FetchFail::Transport(format!("read {url}: {e}")))?
        {
            pw.push(&chunk).await.map_err(|e| FetchFail::BadSource(e.to_string()))?;
        }
        pw.finish().await.map_err(|e| FetchFail::BadSource(e.to_string()))?;
        if let Err(e) = tokio::fs::rename(&part_path, &final_path).await {
            let _ = std::fs::remove_file(&part_path);
            return Err(FetchFail::Local(format!(
                "rename {} -> {}: {e}",
                part_path.display(),
                final_path.display()
            )));
        }
        let perms = std::os::unix::fs::PermissionsExt::from_mode(0o755);
        tokio::fs::set_permissions(&final_path, perms)
            .await
            .map_err(|e| FetchFail::Local(format!("chmod {}: {e}", final_path.display())))?;
        Ok(final_path)
    }

    /// Stage 4: download `version` from the first source that works — at
    /// most [`RELEASE_MAX_SOURCES_PER_ROUND`] sources per call, in the order
    /// given (see [`order_release_sources`]). Dialled exactly like
    /// `gossip_round`: direct HTTP on `address`, otherwise through the ssh
    /// tunnel (`tunnel_endpoint`). `BadSource` and `Transport` move on to
    /// the next source with a warn; `Local` (our own disk) returns at once.
    /// Several sources: failures are collected into one `Transport` error; a single source: as is.
    pub async fn fetch_release(
        &self,
        state: &NodeState,
        sources: Vec<ReleaseSource>,
        version: &str,
        artifact: &crate::release::PlatformArtifact,
        dir: &Path,
    ) -> Result<PathBuf, FetchFail> {
        // Copied out under a short lock, like gossip_round: no cfg lock is
        // held across the awaits below.
        let listen_port = state.cfg.read().unwrap().net.listen_port;
        let mut errors: Vec<String> = Vec::new();
        let mut tried = 0usize;
        // Exactly one source (the update loop): its error is returned as is.
        let single = sources.len() == 1;
        let sources = sources.into_iter().take(RELEASE_MAX_SOURCES_PER_ROUND);
        for src in sources {
            tried += 1;
            let peer = src.id;
            // 1) direct HTTP when an address is known (always preferred)
            // 2) SSH fallback: no address -> local forwarded port
            let (endpoint, via_tunnel) = match src.address.as_deref() {
                Some(addr) => (addr.to_string(), false),
                None => match src.ssh.as_ref() {
                    Some(ssh) => match tunnel_endpoint(state, peer, ssh, listen_port).await {
                        Ok(ep) => (ep.to_string(), true),
                        Err(e) => {
                            tracing::warn!(peer, error = %e, "release source: ssh tunnel unavailable");
                            errors.push(format!("#{peer}: tunnel: {e}"));
                            continue;
                        }
                    },
                    None => {
                        errors.push(format!("#{peer}: no address and no ssh dial"));
                        continue;
                    }
                },
            };
            match self.fetch_release_bin(&endpoint, version, artifact, dir).await {
                Ok(path) => return Ok(path),
                Err(FetchFail::Local(e)) => return Err(FetchFail::Local(e)),
                Err(e) => {
                    tracing::warn!(
                        peer,
                        via_tunnel,
                        error = %e,
                        "release download failed, trying next source"
                    );
                    errors.push(format!("#{peer}: {e}"));
                    // tunnel or peer daemon unhealthy — force a rebuild
                    // next round, as gossip_round does.
                    if via_tunnel {
                        let mut guard = state.tunnels.lock().await;
                        if let Some(tm) = guard.as_mut() {
                            tm.note_dead(peer);
                        }
                    }
                    // The update loop passes exactly one source and reads
                    // the error class (`BadSource` = bad source): return
                    // that error as is instead of the aggregate below.
                    if single {
                        return Err(e);
                    }
                }
            }
        }
        Err(FetchFail::Transport(format!(
            "all {tried} sources failed: {}",
            errors.join("; ")
        )))
    }
}

// ---------- stage 4: release pull (GET /api/release/bin + client) ----------

/// Sources tried per `fetch_release` call (DECISIONS §7: ≤ 3 per cycle, the
/// rest wait for the next tick).
pub const RELEASE_MAX_SOURCES_PER_ROUND: usize = 3;

/// Why a release download failed. Drives the updater's choice (stage 7):
/// `BadSource` / `Transport` → next source; `Local` → stop at once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchFail {
    /// The source answered but is not to be trusted with this release:
    /// 404, wrong size, wrong sha256.
    BadSource(String),
    /// Could not reach the source or the read broke off; also "every source
    /// of this round failed".
    Transport(String),
    /// Our own disk: no free space, write/rename/permission error.
    Local(String),
}

impl std::fmt::Display for FetchFail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FetchFail::BadSource(s) => write!(f, "bad release source: {s}"),
            FetchFail::Transport(s) => write!(f, "release transport: {s}"),
            FetchFail::Local(s) => write!(f, "local release error: {s}"),
        }
    }
}

impl std::error::Error for FetchFail {}

/// One candidate source of a release binary. Built by the updater (stage 7)
/// from the peers whose `relstat.have` lists the version — this stage takes
/// the list as given and only orders it ([`order_release_sources`]).
#[derive(Debug, Clone)]
pub struct ReleaseSource {
    pub id: u32,
    /// Direct HTTP address (`host:port`), if known.
    pub address: Option<String>,
    /// SSH dial spec for the tunnel fallback.
    pub ssh: Option<crate::config::SshDial>,
    /// Unix ms of the last liveness evidence for this peer.
    pub seen_at_ms: Option<u64>,
    /// Whether this peer is our current parent (`state.parent`).
    pub is_parent: bool,
}

/// Order sources as DECISIONS §7 says: parent first, then peers with a
/// direct address, then ssh-only; inside a group the freshest evidence
/// first (`None` = never seen, goes last). `sort_by` is stable — equals keep
/// their incoming order.
pub fn order_release_sources(mut srcs: Vec<ReleaseSource>) -> Vec<ReleaseSource> {
    srcs.sort_by(|a, b| {
        b.is_parent
            .cmp(&a.is_parent)
            .then_with(|| b.address.is_some().cmp(&a.address.is_some()))
            .then_with(|| b.seen_at_ms.cmp(&a.seen_at_ms))
    });
    srcs
}

#[derive(Deserialize)]
pub struct ReleaseBinQuery {
    pub version: String,
}

/// `GET /api/release/bin?version=<v>` (stage 4): stream
/// `<dir>/releases/<v>/<file>` to the peer that asked. "I have it" = the
/// file is on disk, nothing else is checked — the downloader verifies size
/// and sha256 against the signed manifest itself (DECISIONS §7). The version
/// is validated as strict semver BEFORE it becomes a path component, so a
/// traversal attempt is a 400 and never a file read.
async fn release_bin(
    State(state): State<Arc<NodeState>>,
    axum::extract::Query(q): axum::extract::Query<ReleaseBinQuery>,
) -> Response {
    // Strict semver first: the grammar admits only [0-9A-Za-z.+-], no
    // separator can slip into a path. Checked before anything else so a bad
    // version is a 400 whatever this node has on disk.
    if let Err(e) = semver::Version::parse(&q.version) {
        return (
            StatusCode::BAD_REQUEST,
            format!("bad release version {:?}: {e}", q.version),
        )
            .into_response();
    }
    // Without a persist dir (tests, bare runs) there is no release storage
    // and nothing to serve.
    let Some(node_dir) = state.persist_path.as_deref().and_then(|p| p.parent()) else {
        return (
            StatusCode::NOT_FOUND,
            format!("release {} not available here", q.version),
        )
            .into_response();
    };
    let version_dir = node_dir.join(crate::release::RELEASES_DIRNAME).join(&q.version);
    // File name from the local manifest when it IS this release (one
    // artifact per manifest in v1), else the default. The read guard lives
    // for this one statement only.
    let local = state
        .release
        .read()
        .unwrap()
        .as_ref()
        .and_then(|a| serde_json::from_str::<crate::release::ReleaseManifest>(&a.payload).ok());
    let file = crate::release::release_file_name(local.as_ref(), &q.version);
    let path = version_dir.join(&file);
    let meta = match tokio::fs::metadata(&path).await {
        Ok(m) if m.is_file() => m,
        _ => {
            return (
                StatusCode::NOT_FOUND,
                format!("release {} not available here", q.version),
            )
                .into_response()
        }
    };
    let handle = match tokio::fs::File::open(&path).await {
        Ok(f) => f,
        Err(_) => {
            return (
                StatusCode::NOT_FOUND,
                format!("release {} not available here", q.version),
            )
                .into_response()
        }
    };
    // 64 KiB chunks off the disk; the stream ends after one read error.
    use tokio::io::AsyncReadExt;
    let stream = futures_util::stream::unfold(
        (handle, vec![0u8; 65536], false),
        |(mut f, mut buf, dead)| async move {
            if dead {
                return None;
            }
            match f.read(&mut buf).await {
                Ok(0) => None,
                Ok(n) => Some((
                    Ok(axum::body::Bytes::copy_from_slice(&buf[..n])),
                    (f, buf, false),
                )),
                Err(e) => Some((Err(e), (f, buf, true))),
            }
        },
    );
    let mut resp = Response::new(axum::body::Body::from_stream(stream));
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/octet-stream"),
    );
    resp.headers_mut().insert(
        axum::http::header::CONTENT_LENGTH,
        axum::http::HeaderValue::from_str(&meta.len().to_string()).expect("content-length is digits"),
    );
    resp
}

// ---------- router ----------

pub fn router(state: Arc<NodeState>) -> Router {
    Router::new()
        .route("/", get(root_redirect))
        .route("/api/health", get(health))
        .route(
            "/api/gossip",
            post(gossip).route_layer(axum::middleware::from_fn_with_state(
                state.clone(),
                auth_middleware,
            )),
        )
        .route(
            "/api/state",
            get(state_handler).route_layer(axum::middleware::from_fn_with_state(
                state.clone(),
                auth_middleware,
            )),
        )
        .route(
            "/api/channel",
            post(channel_set).delete(channel_clear).route_layer(axum::middleware::from_fn_with_state(
                state.clone(),
                auth_middleware,
            )),
        )
        // Stage 4: release binary pull — a peer fetches `<v>` from us; the
        // downloader verifies size + sha256 against the signed manifest.
        .route(
            "/api/release/bin",
            get(release_bin).route_layer(axum::middleware::from_fn_with_state(
                state.clone(),
                auth_middleware,
            )),
        )
        // Stage 7a: local update settings of THIS node (`update.toml` next
        // to network.toml) — any node, not parent-only: each operator
        // sets their own node's policy.
        .route(
            "/api/release/mode",
            post(release_mode).route_layer(axum::middleware::from_fn_with_state(
                state.clone(),
                auth_middleware,
            )),
        )
        .route(
            "/api/release/pin",
            post(release_pin).route_layer(axum::middleware::from_fn_with_state(
                state.clone(),
                auth_middleware,
            )),
        )
        // Stage 9-1: operator commands for THIS node's update loop
        // (`echoeye release apply|unblock`, stage 9-2) — any node.
        .route(
            "/api/release/apply",
            post(release_apply).route_layer(axum::middleware::from_fn_with_state(
                state.clone(),
                auth_middleware,
            )),
        )
        .route(
            "/api/release/unblock",
            post(release_unblock).route_layer(axum::middleware::from_fn_with_state(
                state.clone(),
                auth_middleware,
            )),
        )
        // Stage 10a-2: the publish side's entry point — `echoeye release
        // publish` hands the signed envelope to the seed node's daemon
        // (localhost); the file itself was copied into `releases/<v>/`
        // before the call, gossip spreads the manifest from here.
        .route(
            "/api/release/announce",
            post(release_announce).route_layer(axum::middleware::from_fn_with_state(
                state.clone(),
                auth_middleware,
            )),
        )
        // Stage 8c-1: full release status report (own block, latest, a row
        // per configured node) for the CLI (8c-2) and the UI (8c-3).
        .route(
            "/api/release/status",
            get(release_status).route_layer(axum::middleware::from_fn_with_state(
                state.clone(),
                auth_middleware,
            )),
        )
        // M6: web UI routes on the mesh port too (a browser bounced here
        // by the "/" compass finds the login page); the X-Em-Token wire
        // routes above are untouched.
        .with_state(state.clone())
        .merge(crate::webui::router(state))
}

/// Bind the mesh listener (the web UI's `/ui` routes ride on it too).
/// `host` is `[net] listen_host` — `0.0.0.0` (the historical default) or a
/// specific interface, e.g. `127.0.0.1` for a dial-out-only node.
pub async fn serve(state: Arc<NodeState>, host: &str, port: u16) -> anyhow::Result<()> {
    let ip: std::net::IpAddr = host.parse().map_err(|_| {
        anyhow::anyhow!("invalid [net] listen_host {host:?}: expected an IP address")
    })?;
    let addr = SocketAddr::new(ip, port);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "listening");
    axum::serve(listener, router(state)).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---------- M3.6: unit liveness in state replies ----------

    #[test]
    fn snapshot_msg_carries_units() {
        let state = test_state();
        state.set_units(vec![
            crate::selfstats::UnitStatus { name: "zeroclaw.service".into(), active: true },
            crate::selfstats::UnitStatus { name: "docker.service".into(), active: false },
        ]);
        let msg = state.snapshot_msg();
        assert_eq!(msg.units.len(), 2);
        assert!(msg.units[0].active);
        assert!(!msg.units[1].active);
        // and it serializes into the /api/state wire format
        let j = serde_json::to_value(&msg).unwrap();
        assert_eq!(j["units"][0]["name"], "zeroclaw.service");
        assert_eq!(j["units"][1]["active"], false);
    }

    #[test]
    fn gossip_message_without_units_still_parses() {
        // Pre-M3.6 wire format (no units key) must stay deserializable.
        let raw = r#"{
            "from": 2, "revision": 1,
            "nodes": [], "edges": [], "probes": [], "seen": []
        }"#;
        let msg: GossipMessage = serde_json::from_str(raw).expect("legacy message parses");
        assert!(msg.units.is_empty());
    }

    // ---------- merge unit tests ----------

    #[test]
    fn merge_adopts_newer_revision() {
        let local = NetworkConfig::bootstrap("s".into(), "n1".into());
        let shared = RwLock::new(local);
        let msg = GossipMessage {
            from: 2,
            revision: 5,
            nodes: vec![
                NodeEntry { id: 1, name: "n1".into(), public_key: None, address: None, ssh: None },
                NodeEntry { id: 2, name: "n2".into(), public_key: None, address: Some("10.0.0.2:8687".into()), ssh: None },
            ],
            edges: vec![EdgeEntry { a: 2, b: 1, latency_ms: Some(7) }],
            probes: vec![], ssh: vec![], seen: vec![], units: vec![], docker: vec![], channels: None,
            release: None,
            relstat: None,
        };
        merge_into(&shared, &msg);
        let g = shared.read().unwrap();
        assert_eq!(g.revision, 5);
        assert_eq!(g.nodes.len(), 2);
        // edge normalized to (min, max)
        assert!(g.edges.iter().any(|e| e.a == 1 && e.b == 2 && e.latency_ms == Some(7)));
    }

    #[test]
    fn merge_ignores_older_revision() {
        let mut local = NetworkConfig::bootstrap("s".into(), "n1".into());
        local.revision = 9;
        local.recompute_hash();
        let shared = RwLock::new(local);
        let msg = GossipMessage {
            from: 2,
            revision: 2,
            nodes: vec![NodeEntry { id: 9, name: "x".into(), public_key: None, address: None, ssh: None }],
            edges: vec![],
            probes: vec![], ssh: vec![], seen: vec![], units: vec![], docker: vec![], channels: None,
            release: None,
            relstat: None,
        };
        merge_into(&shared, &msg);
        let g = shared.read().unwrap();
        assert_eq!(g.revision, 9);
        assert!(!g.nodes.iter().any(|n| n.id == 9));
    }

    #[test]
    fn adopt_preserves_local_latencies() {
        let mut local = NetworkConfig::bootstrap("s".into(), "n1".into());
        local.edges.push(EdgeEntry { a: 1, b: 2, latency_ms: Some(42) });
        local.recompute_hash();
        let shared = RwLock::new(local);
        // newer revision from a peer whose edge has NO latency yet
        let msg = GossipMessage {
            from: 2,
            revision: 7,
            nodes: vec![
                NodeEntry { id: 1, name: "n1".into(), public_key: None, address: None, ssh: None },
                NodeEntry { id: 2, name: "n2".into(), public_key: None, address: None, ssh: None },
            ],
            edges: vec![EdgeEntry { a: 1, b: 2, latency_ms: None }],
            probes: vec![], ssh: vec![], seen: vec![], units: vec![], docker: vec![], channels: None,
            release: None,
            relstat: None,
        };
        merge_into(&shared, &msg);
        let g = shared.read().unwrap();
        assert_eq!(g.revision, 7);
        assert!(
            g.edges.iter().any(|e| e.a == 1 && e.b == 2 && e.latency_ms == Some(42)),
            "locally measured latency must survive adoption"
        );
    }

    #[test]
    fn same_admin_content_exchanges_latencies() {
        // identical admin content on both sides, only the peer knows the latency
        let mut local = NetworkConfig::bootstrap("s".into(), "n1".into());
        local.nodes.push(NodeEntry { id: 2, name: "n2".into(), public_key: None, address: None, ssh: None });
        local.edges.push(EdgeEntry { a: 1, b: 2, latency_ms: None });
        local.recompute_hash();
        let shared = RwLock::new(local);
        let msg = GossipMessage {
            from: 2,
            revision: shared.read().unwrap().revision,
            nodes: vec![
                NodeEntry { id: 1, name: "n1".into(), public_key: None, address: None, ssh: None },
                NodeEntry { id: 2, name: "n2".into(), public_key: None, address: None, ssh: None },
            ],
            edges: vec![EdgeEntry { a: 2, b: 1, latency_ms: Some(12) }],
            probes: vec![], ssh: vec![], seen: vec![], units: vec![], docker: vec![], channels: None,
            release: None,
            relstat: None,
        };
        merge_into(&shared, &msg);
        let g = shared.read().unwrap();
        assert!(
            g.edges.iter().any(|e| e.a == 1 && e.b == 2 && e.latency_ms == Some(12)),
            "latency from the peer must fill our missing value"
        );
    }

    #[test]
    fn same_revision_fork_converges_deterministically() {
        // two nodes bootstrapped independently: same revision, different node sets
        let mut a = NetworkConfig::bootstrap("s".into(), "n1".into());
        a.revision = 5;
        let mut b = NetworkConfig::bootstrap("s".into(), "n2".into());
        b.self_id = 2;
        b.nodes[0].id = 2;
        b.revision = 5;
        a.recompute_hash();
        b.recompute_hash();

        let shared_a = RwLock::new(a);
        let shared_b = RwLock::new(b);

        // each receives the other's snapshot (like a real gossip exchange)
        let msg_b_to_a = shared_b.read().unwrap().clone();
        let msg_a_to_b = shared_a.read().unwrap().clone();
        merge_into(
            &shared_a,
            &GossipMessage { from: 2, revision: msg_b_to_a.revision, nodes: msg_b_to_a.nodes.clone(), edges: msg_b_to_a.edges.clone(), probes: vec![], ssh: vec![], seen: vec![], units: vec![], docker: vec![], channels: None, release: None, relstat: None },
        );
        merge_into(
            &shared_b,
            &GossipMessage { from: 1, revision: msg_a_to_b.revision, nodes: msg_a_to_b.nodes.clone(), edges: msg_a_to_b.edges.clone(), probes: vec![], ssh: vec![], seen: vec![], units: vec![], docker: vec![], channels: None, release: None, relstat: None },
        );

        let ga = shared_a.read().unwrap();
        let gb = shared_b.read().unwrap();
        let ha = admin_hash(ga.revision, &ga.nodes, &ga.edges);
        let hb = admin_hash(gb.revision, &gb.nodes, &gb.edges);
        assert_eq!(
            ha, hb,
            "both sides must converge to the same admin content after a fork"
        );
        // both know both nodes (loser adopts winner content, ensure_self re-adds self)
        assert!(ga.nodes.iter().any(|n| n.id == 1) && ga.nodes.iter().any(|n| n.id == 2));
        assert!(gb.nodes.iter().any(|n| n.id == 1) && gb.nodes.iter().any(|n| n.id == 2));
    }

    #[test]
    fn persist_writes_merged_config_to_disk() {
        let dir = std::env::temp_dir().join("em-persist-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("network.toml");
        let _ = std::fs::remove_file(&path);

        let state = NodeState::with_persist(
            NetworkConfig::bootstrap("s".into(), "n1".into()),
            path.clone(),
        );
        merge_into(
            &state.cfg,
            &GossipMessage {
                from: 2,
                revision: 3,
                nodes: vec![NodeEntry { id: 2, name: "n2".into(), public_key: None, address: None, ssh: None }],
                edges: vec![],
            probes: vec![], ssh: vec![], seen: vec![], units: vec![], docker: vec![], channels: None,
            release: None,
            relstat: None,
            },
        );
        state.persist();

        let loaded = NetworkConfig::load(&path).unwrap();
        assert_eq!(loaded.revision, 3);
        assert!(loaded.nodes.iter().any(|n| n.id == 2));
    }

    // ---------- HTTP integration tests ----------

    fn test_state() -> Arc<NodeState> {
        Arc::new(NodeState::new(NetworkConfig::bootstrap("test-secret".into(), "n1".into())))
    }

    #[tokio::test]
    async fn gossip_requires_valid_token() {
        let state = test_state();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = state.clone();
        tokio::spawn(async move { axum::serve(listener, router(srv)).await.unwrap() });

        let client = reqwest::Client::new();

        // no headers -> 401
        let r = client
            .post(format!("http://127.0.0.1:{port}/api/gossip"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401);

        // valid token -> 200 with the peer's snapshot as JSON
        let nc = NodeClient::new("test-secret".into(), 1);
        let msg = GossipMessage {
            from: 2,
            revision: 1,
            nodes: vec![],
            edges: vec![],
            probes: vec![], ssh: vec![], seen: vec![], units: vec![], docker: vec![], channels: None,
            release: None,
            relstat: None,
        };
        let reply = nc.gossip(&format!("127.0.0.1:{port}"), &msg).await.unwrap();
        assert_eq!(reply.from, 1);
        assert_eq!(reply.revision, 1);

        // state endpoint: valid token -> snapshot, no token -> 401
        let st = nc.state(&format!("127.0.0.1:{port}")).await.unwrap();
        assert_eq!(st.from, 1);
        let r = client
            .get(format!("http://127.0.0.1:{port}/api/state"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401);

        // wrong secret -> 401 (token from different secret)
        let bad = NodeClient::new("other-secret".into(), 1);
        let r = bad
            .http
            .post(format!("http://127.0.0.1:{port}/api/gossip"))
            .headers(bad.auth_headers())
            .json(&msg)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401);
    }

    #[tokio::test]
    async fn gossip_round_converges_two_nodes() {
        let mut cfg_a = NetworkConfig::bootstrap("test-secret".into(), "node-1".into());
        let mut cfg_b = NetworkConfig::bootstrap("test-secret".into(), "node-2".into());
        cfg_b.self_id = 2;
        cfg_b.nodes[0].id = 2;
        cfg_a.recompute_hash();
        cfg_b.recompute_hash();

        let state_a = Arc::new(NodeState::new(cfg_a));
        let state_b = Arc::new(NodeState::new(cfg_b));

        let la = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lb = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_a = la.local_addr().unwrap().port();
        let port_b = lb.local_addr().unwrap().port();
        let sa = state_a.clone();
        tokio::spawn(async move { axum::serve(la, router(sa)).await.unwrap() });
        let sb = state_b.clone();
        tokio::spawn(async move { axum::serve(lb, router(sb)).await.unwrap() });

        // wire addresses (normally configured at join time / M5 deploy)
        {
            let mut g = state_a.cfg.write().unwrap();
            g.nodes.push(NodeEntry {
                id: 2,
                name: "node-2".into(),
                public_key: None,
                address: Some(format!("127.0.0.1:{port_b}")), ssh: None,
            });
            g.recompute_hash();
        }
        {
            let mut g = state_b.cfg.write().unwrap();
            g.nodes.push(NodeEntry {
                id: 1,
                name: "node-1".into(),
                public_key: None,
                address: Some(format!("127.0.0.1:{port_a}")), ssh: None,
            });
            g.recompute_hash();
        }

        // A gossips to B
        let client_a = NodeClient::new("test-secret".into(), 1);
        let res = gossip_round(&state_a, &client_a).await;
        assert_eq!(res.len(), 1);
        assert!(res[0].1.is_some(), "gossip to node-2 should succeed");
        {
            let g = state_a.cfg.read().unwrap();
            assert_eq!(g.nodes.len(), 2, "A should know both nodes");
            assert!(
                g.edges.iter().any(|e| e.a == 1 && e.b == 2 && e.latency_ms.is_some()),
                "A should have measured latency to B"
            );
        }

        // B gossips to A
        let client_b = NodeClient::new("test-secret".into(), 2);
        let res_b = gossip_round(&state_b, &client_b).await;
        assert!(res_b[0].1.is_some());
        {
            let g = state_b.cfg.read().unwrap();
            assert_eq!(g.nodes.len(), 2);
            assert!(g.edges.iter().any(|e| e.a == 1 && e.b == 2 && e.latency_ms.is_some()));
        }
    }

    // ---------- M3.3 probe sharing ----------

    use crate::checks::{chrono_pseudo::Ts, CheckOutcome, SiteProbe};

    fn probe(check: &str, node: u32, at_ms: u64, outcome: CheckOutcome) -> SiteProbe {
        SiteProbe { check_id: check.into(), node_id: node, measured_at: Ts(at_ms), outcome, status: None, ip: None }
    }

    fn table_of(list: &[SiteProbe]) -> RwLock<ProbeTable> {
        let mut t = ProbeTable::new();
        for p in list {
            t.insert((p.check_id.clone(), p.node_id), p.clone());
        }
        RwLock::new(t)
    }

    fn sorted_table(t: &RwLock<ProbeTable>) -> Vec<SiteProbe> {
        let mut v: Vec<SiteProbe> = t.read().unwrap().values().cloned().collect();
        v.sort_by_key(|p| (p.check_id.clone(), p.node_id));
        v
    }

    #[test]
    fn probe_merge_is_commutative_and_latest_wins() {
        let a = vec![
            probe("c1", 1, 1_000, CheckOutcome::Ok { latency_ms: 10 }),
            probe("c1", 2, 900, CheckOutcome::Ok { latency_ms: 20 }),
            probe("c2", 1, 800, CheckOutcome::Fail { reason: "old".into() }),
        ];
        let b = vec![
            probe("c1", 1, 1_500, CheckOutcome::Ok { latency_ms: 11 }), // newer: must win
            probe("c1", 3, 1_200, CheckOutcome::Ok { latency_ms: 30 }), // new key: union
            probe("c2", 1, 900, CheckOutcome::Ok { latency_ms: 40 }),   // newer: outcome flips
        ];
        let ta = table_of(&a);
        let tb = table_of(&b);
        merge_probes(&ta, &b);
        merge_probes(&tb, &a);

        let (va, vb) = (sorted_table(&ta), sorted_table(&tb));
        assert_eq!(va, vb, "merge must be commutative: both sides identical after one exchange");
        assert_eq!(va.len(), 4, "union of keys: c1/1, c1/2, c1/3, c2/1");
        let t = ta.read().unwrap();
        assert_eq!(
            t.get(&("c1".into(), 1)).unwrap().measured_at.unix_ms(),
            1_500,
            "latest measured_at wins"
        );
        assert_eq!(
            t.get(&("c2".into(), 1)).unwrap().outcome,
            CheckOutcome::Ok { latency_ms: 40 },
            "newer result replaces older even across outcome classes"
        );
    }

    #[test]
    fn probe_merge_tie_breaks_deterministically() {
        // same key, same timestamp, different content: the larger serialized
        // probe wins on BOTH sides — commutativity must not depend on order
        let x = probe("c", 1, 5_000, CheckOutcome::Fail { reason: "aaa".into() });
        let y = probe("c", 1, 5_000, CheckOutcome::Fail { reason: "zzz".into() });
        let ta = table_of(std::slice::from_ref(&x));
        let tb = table_of(std::slice::from_ref(&y));
        merge_probes(&ta, &[y]);
        merge_probes(&tb, &[x]);
        assert_eq!(sorted_table(&ta), sorted_table(&tb), "tie must resolve identically on both sides");
    }

    #[test]
    fn gossip_message_without_probes_still_parses() {
        // wire format from a pre-M3.3 binary
        let raw = r#"{"from":2,"revision":3,"nodes":[],"edges":[]}"#;
        let msg: GossipMessage = serde_json::from_str(raw).unwrap();
        assert_eq!(msg.from, 2);
        assert!(msg.probes.is_empty());
    }

    #[test]
    fn probe_results_not_persisted_into_config() {
        let dir = std::env::temp_dir().join("em-m33-nopersist");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("network.toml");
        let _ = std::fs::remove_file(&path);

        let state = NodeState::with_persist(
            NetworkConfig::bootstrap("s".into(), "n1".into()),
            path.clone(),
        );
        state.record_own_probe(probe("web", 1, 42, CheckOutcome::Ok { latency_ms: 5 }));
        state.persist();

        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("probe"), "probe data must not leak into network.toml");
        let loaded = NetworkConfig::load(&path).unwrap();
        let before = loaded.content_hash.clone();
        // a gossip carrying probes must not change the persisted admin hash
        merge_probes(&state.probes, &[probe("web", 2, 50, CheckOutcome::Ok { latency_ms: 7 })]);
        state.persist();
        let after = NetworkConfig::load(&path).unwrap().content_hash;
        assert_eq!(before, after, "admin_hash must be unaffected by probe data");
    }

    #[tokio::test]
    async fn probes_converge_in_one_exchange_round() {
        let mut cfg_a = NetworkConfig::bootstrap("test-secret".into(), "node-1".into());
        let mut cfg_b = NetworkConfig::bootstrap("test-secret".into(), "node-2".into());
        cfg_b.self_id = 2;
        cfg_b.nodes[0].id = 2;
        cfg_a.recompute_hash();
        cfg_b.recompute_hash();

        let state_a = Arc::new(NodeState::new(cfg_a));
        let state_b = Arc::new(NodeState::new(cfg_b));

        // each side has ONLY its own probe result
        state_a.record_own_probe(probe("web", 1, 1_000, CheckOutcome::Ok { latency_ms: 10 }));
        state_b.record_own_probe(probe("web", 2, 1_000, CheckOutcome::Fail { reason: "conn refused".into() }));

        let lb = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_b = lb.local_addr().unwrap().port();
        let sb = state_b.clone();
        tokio::spawn(async move { axum::serve(lb, router(sb)).await.unwrap() });

        {
            let mut g = state_a.cfg.write().unwrap();
            g.nodes.push(NodeEntry {
                id: 2,
                name: "node-2".into(),
                public_key: None,
                address: Some(format!("127.0.0.1:{port_b}")), ssh: None,
            });
            g.recompute_hash();
        }

        // ONE round: A pushes (B merges A's probes), B replies (A merges B's)
        let client_a = NodeClient::new("test-secret".into(), 1);
        let res = gossip_round(&state_a, &client_a).await;
        assert_eq!(res.len(), 1);
        assert!(res[0].1.is_some(), "gossip must succeed");

        for (state, label) in [(&state_a, "A"), (&state_b, "B")] {
            let t = state.probes.read().unwrap();
            assert_eq!(t.len(), 2, "{label} must hold both nodes' results after one round");
            assert!(t.contains_key(&("web".into(), 1)), "{label} missing node-1 result");
            assert!(t.contains_key(&("web".into(), 2)), "{label} missing node-2 result");
        }
    }

    // ---------- M3.2: ssh matrix sharing ----------

    #[test]
    fn gossip_message_without_ssh_field_parses() {
        // wire format from a pre-M3.2 binary
        let raw = r#"{"from":2,"revision":3,"nodes":[],"edges":[]}"#;
        let msg: GossipMessage = serde_json::from_str(raw).unwrap();
        assert_eq!(msg.from, 2);
        assert!(msg.ssh.is_empty());
    }

    #[test]
    fn ssh_results_not_persisted_into_config() {
        let dir = std::env::temp_dir().join("em-m32-nopersist");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("network.toml");
        let _ = std::fs::remove_file(&path);

        let state = NodeState::with_persist(
            NetworkConfig::bootstrap("s".into(), "n1".into()),
            path.clone(),
        );
        state.record_own_ssh_probe(crate::sshmatrix::SshProbe {
            from: 1,
            to: 2,
            measured_at: Ts(42),
            outcome: CheckOutcome::Ok { latency_ms: 5 },
            banner: Some("SSH-2.0-test".into()),
        });
        state.persist();
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("SSH-2.0-test"), "ssh probe data must not leak into network.toml");
        assert!(!raw.contains("measured_at"), "probe fields must not leak into network.toml");
        let before = NetworkConfig::load(&path).unwrap().content_hash.clone();
        // a gossip carrying ssh rows must not change the persisted admin hash
        crate::sshmatrix::merge_ssh_probes(
            &state.ssh_matrix,
            &[crate::sshmatrix::SshProbe {
                from: 2,
                to: 1,
                measured_at: Ts(50),
                outcome: CheckOutcome::Ok { latency_ms: 7 },
                banner: None,
            }],
        );
        state.persist();
        let after = NetworkConfig::load(&path).unwrap().content_hash;
        assert_eq!(before, after, "admin_hash must be unaffected by ssh matrix data");
    }

    #[tokio::test]
    async fn ssh_matrix_converges_in_one_exchange_round() {
        let mut cfg_a = NetworkConfig::bootstrap("test-secret".into(), "node-1".into());
        let mut cfg_b = NetworkConfig::bootstrap("test-secret".into(), "node-2".into());
        cfg_b.self_id = 2;
        cfg_b.nodes[0].id = 2;
        cfg_a.recompute_hash();
        cfg_b.recompute_hash();

        let state_a = Arc::new(NodeState::new(cfg_a));
        let state_b = Arc::new(NodeState::new(cfg_b));

        // each side holds ONLY its own directed rows (A probed B and C,
        // B probed A and C — as if C is a third node both can see)
        let own = |from: u32, to: u32| crate::sshmatrix::SshProbe {
            from,
            to,
            measured_at: Ts(1_000),
            outcome: CheckOutcome::Ok { latency_ms: 10 },
            banner: Some(format!("SSH-2.0-node{to}")),
        };
        state_a.record_own_ssh_probe(own(1, 2));
        state_b.record_own_ssh_probe(own(2, 1));

        let lb = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_b = lb.local_addr().unwrap().port();
        let sb = state_b.clone();
        tokio::spawn(async move { axum::serve(lb, router(sb)).await.unwrap() });

        {
            let mut g = state_a.cfg.write().unwrap();
            g.nodes.push(NodeEntry {
                id: 2,
                name: "node-2".into(),
                public_key: None,
                address: Some(format!("127.0.0.1:{port_b}")), ssh: None,
            });
            g.recompute_hash();
        }

        // ONE round: A pushes (B merges A's rows), B replies (A merges B's)
        let client_a = NodeClient::new("test-secret".into(), 1);
        let res = gossip_round(&state_a, &client_a).await;
        assert!(res[0].1.is_some(), "gossip must succeed");

        for (state, label) in [(&state_a, "A"), (&state_b, "B")] {
            let m = state.ssh_matrix.read().unwrap();
            assert_eq!(m.len(), 2, "{label} must hold both directed rows after one round");
            assert!(m.contains_key(&(1, 2)), "{label} missing row 1->2");
            assert!(m.contains_key(&(2, 1)), "{label} missing row 2->1");
        }
    }

    // ---------- M3.5: docker snapshots through gossip ----------

    fn docker_probe_of(node_id: u32, at_ms: u64, names: &[&str]) -> crate::docker::DockerProbe {
        crate::docker::DockerProbe {
            node_id,
            measured_at: Ts(at_ms),
            containers: names
                .iter()
                .map(|n| crate::docker::DockerContainer {
                    name: (*n).into(),
                    state: "running".into(),
                    status: "Up 1 minute".into(),
                    health: None,
                })
                .collect(),
            error: None,
        }
    }

    #[test]
    fn snapshot_msg_carries_docker() {
        let state = test_state();
        state.record_own_docker_probe(docker_probe_of(1, 1_000, &["searxng", "npm"]));
        let msg = state.snapshot_msg();
        assert_eq!(msg.docker.len(), 1);
        assert_eq!(msg.docker[0].node_id, 1);
        assert_eq!(msg.docker[0].containers.len(), 2);
        // and it serializes into the /api/state wire format
        let j = serde_json::to_value(&msg).unwrap();
        assert_eq!(j["docker"][0]["containers"][0]["name"], "searxng");
    }

    #[test]
    fn gossip_message_without_docker_field_parses() {
        // Pre-M3.5 wire format (no docker key) must stay deserializable.
        let raw = r#"{
            "from": 2, "revision": 1,
            "nodes": [], "edges": [], "probes": [], "seen": []
        }"#;
        let msg: GossipMessage = serde_json::from_str(raw).expect("legacy message parses");
        assert!(msg.docker.is_empty());
        // and the docker key never appears in an empty snapshot (skip rule)
        let empty = serde_json::to_value(test_state().snapshot_msg()).unwrap();
        assert!(empty.get("docker").is_none());
    }

    #[tokio::test]
    async fn gossip_handler_merges_docker_rows() {
        // the inbound merge site (transport::gossip handler) must update
        // the shared table and echo it back in the reply snapshot
        let state = test_state();
        let msg = GossipMessage {
            from: 2,
            revision: 1,
            nodes: vec![],
            edges: vec![],
            probes: vec![], ssh: vec![], seen: vec![], units: vec![],
            docker: vec![docker_probe_of(2, 1_000, &["searxng"])],
            channels: None,
            release: None,
            relstat: None,
        };
        let reply = gossip(State(state.clone()), Json(msg)).await;
        let t = state.docker.read().unwrap();
        assert_eq!(t.len(), 1, "handler must merge the peer's docker row");
        assert_eq!(t.get(&2).unwrap().containers[0].name, "searxng");
        drop(t);
        // push-pull: our reply carries the freshly merged row back
        assert_eq!(reply.0.docker.len(), 1);
        assert_eq!(reply.0.docker[0].node_id, 2);
    }

    // ---------- M4.4: network delivery channels ----------

    fn channel_state_of(version: u64, topic: &str) -> crate::channels::ChannelState {
        crate::channels::ChannelState {
            version,
            channel: (version > 0).then(|| crate::channels::DeliveryChannel::Ntfy {
                url: "http://127.0.0.1:9999".into(),
                topic: topic.into(),
                priority_down: 4,
                priority_recovered: 3,
            }),
        }
    }

    #[test]
    fn snapshot_msg_carries_channels_only_after_first_version() {
        // version 0 = "know nothing": stays off the wire entirely
        // (empty snapshots stay byte-identical to pre-M4.4)
        let state = test_state();
        assert!(state.snapshot_msg().channels.is_none());
        let j = serde_json::to_value(state.snapshot_msg()).unwrap();
        assert!(j.get("channels").is_none(), "skip rule keeps v0 off the wire");

        // once a version exists the full state rides every snapshot
        assert!(state.apply_channel(Some(&channel_state_of(1, "test-topic"))));
        let msg = state.snapshot_msg();
        let st = msg.channels.as_ref().expect("version 1 rides the snapshot");
        assert_eq!(st.version, 1);
        let j = serde_json::to_value(&msg).unwrap();
        assert_eq!(j["channels"]["version"], 1);
        assert_eq!(j["channels"]["channel"]["kind"], "ntfy");
    }

    #[test]
    fn apply_channel_advances_state_and_caches_to_channel_json() {
        let dir = std::env::temp_dir().join("em-channel-apply-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("network.toml");
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(dir.join(crate::channels::CACHE_FILENAME));

        let state = Arc::new(NodeState::with_persist(
            NetworkConfig::bootstrap("s".into(), "n1".into()),
            path,
        ));

        // None incoming (peer knows nothing) never touches local state
        assert!(!state.apply_channel(None));
        assert_eq!(
            *state.channels.read().unwrap(),
            crate::channels::ChannelState::unknown()
        );

        // strictly-forward merge + channel.json written next to network.toml
        assert!(state.apply_channel(Some(&channel_state_of(2, "test-topic"))));
        assert_eq!(state.channels.read().unwrap().version, 2);
        let cached = crate::channels::load_cache(&dir);
        assert_eq!(cached.version, 2, "cache is refreshed when the version advances");

        // equal/older incoming = no-op, local state untouched
        assert!(!state.apply_channel(Some(&channel_state_of(2, "test-topic-2"))));
        assert!(!state.apply_channel(Some(&channel_state_of(1, "test-topic-2"))));
        assert_eq!(
            state
                .channels
                .read()
                .unwrap()
                .channel
                .as_ref()
                .unwrap()
                .to_ntfy_params()
                .topic,
            "test-topic",
            "out-of-order gossip must not roll the channel back"
        );
    }

    #[test]
    fn apply_channel_without_persist_path_skips_cache() {
        // plain NodeState::new (tests, in-memory runs) must not write
        // any file — persist_path None means no cache, by design.
        let state = test_state();
        assert!(state.apply_channel(Some(&channel_state_of(3, "test-topic"))));
        assert_eq!(state.channels.read().unwrap().version, 3);
    }

    #[test]
    fn gossip_message_without_channels_field_parses() {
        // Pre-M4.4 wire format (no channels key) must stay deserializable
        // and merge as a no-op.
        let raw = r#"{
            "from": 2, "revision": 1,
            "nodes": [], "edges": [], "probes": [], "seen": []
        }"#;
        let msg: GossipMessage = serde_json::from_str(raw).expect("legacy message parses");
        assert!(msg.channels.is_none());

        let state = test_state();
        state.apply_channel(Some(&channel_state_of(1, "test-topic")));
        state.apply_channel(msg.channels.as_ref());
        assert_eq!(
            state.channels.read().unwrap().version,
            1,
            "legacy peer cannot roll us back"
        );
    }

    #[test]
    fn gossip_message_with_unknown_channel_kind_degrades_to_none() {
        // A NEWER binary gossiping a future channel kind (say
        // "telegram") must not break topology exchange on this binary:
        // channels::deserialize_channels_gossip turns it into None,
        // the rest of the message merges as usual.
        let raw = r#"{
            "from": 2, "revision": 1,
            "nodes": [], "edges": [], "probes": [], "seen": [],
            "channels": { "version": 4, "channel": { "kind": "telegram", "chat": 42 } }
        }"#;
        let msg: GossipMessage =
            serde_json::from_str(raw).expect("unknown kind must not fail the message");
        assert!(
            msg.channels.is_none(),
            "unknown kind degrades to None (ignored until upgrade)"
        );
    }

    // ---------- stage 3: binary releases through gossip ----------

    fn release_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng)
    }

    /// A valid signed release announce for `version` (one artifact), made
    /// with `key` — the publisher's side of the protocol.
    fn release_announce(
        key: &ed25519_dalek::SigningKey,
        version: &str,
    ) -> crate::release::ReleaseAnnounce {
        let m = crate::release::ReleaseManifest {
            format: crate::release::MANIFEST_FORMAT,
            version: version.into(),
            released_at: "2026-11-28T02:10:00Z".into(),
            key_id: crate::release::key_id(&key.verifying_key()),
            artifacts: vec![crate::release::PlatformArtifact {
                target: "x86_64-unknown-linux-musl".into(),
                file: "echoeye".into(),
                size: 7_340_032,
                sha256: "ab".repeat(32),
                min_runner: "0.3.0".into(),
            }],
        };
        crate::release::sign_manifest(&m, key).unwrap()
    }

    #[test]
    fn gossip_message_without_release_field_parses() {
        // Pre-stage-3 wire format (no release key) must stay deserializable
        // and merge as a no-op.
        let raw = r#"{
            "from": 2, "revision": 1,
            "nodes": [], "edges": [], "probes": [], "seen": []
        }"#;
        let msg: GossipMessage = serde_json::from_str(raw).expect("legacy message parses");
        assert!(msg.release.is_none());
        let state = test_state();
        state.set_release_pubkey(Some(release_key().verifying_key()));
        assert!(!state.apply_release(msg.release.as_ref()));
        assert!(state.snapshot_msg().release.is_none());
    }

    #[test]
    fn gossip_message_with_undecodable_release_degrades_to_none() {
        // A NEWER binary gossiping another release shape — or a peer sending
        // plain garbage — must not break topology exchange on this binary:
        // release::deserialize_release_gossip turns it into None, the rest
        // of the message merges as usual.
        for raw in [
            r#"{ "from": 2, "revision": 1, "nodes": [], "edges": [], "probes": [], "seen": [],
                 "release": { "foo": 1 } }"#,
            r#"{ "from": 2, "revision": 1, "nodes": [], "edges": [], "probes": [], "seen": [],
                 "release": 5 }"#,
            r#"{ "from": 2, "revision": 1, "nodes": [], "edges": [], "probes": [], "seen": [],
                 "release": { "payload": "abc" } }"#,
        ] {
            let msg: GossipMessage =
                serde_json::from_str(raw).expect("undecodable release must not fail the message");
            assert!(msg.release.is_none(), "undecodable release degrades to None");
            assert_eq!(msg.from, 2, "the rest of the message is intact");
        }
    }

    #[test]
    fn snapshot_msg_without_release_keeps_field_off_the_wire() {
        // Nodes without a release must stay byte-identical to pre-stage-3
        // snapshots: the key never appears on the wire.
        let state = test_state();
        let msg = state.snapshot_msg();
        assert!(msg.release.is_none());
        let j = serde_json::to_value(&msg).unwrap();
        assert!(j.get("release").is_none(), "skip rule keeps None off the wire");
        assert!(!serde_json::to_string(&msg).unwrap().contains("\"release\""));
    }

    #[test]
    fn apply_release_accepts_verifies_and_caches_to_release_json() {
        let dir = std::env::temp_dir().join(format!("em-release-apply-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("network.toml");
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(dir.join(crate::release::RELEASE_CACHE_FILENAME));

        let key = release_key();
        let pubkey = key.verifying_key();
        let ann = release_announce(&key, "0.3.0");
        let cache = dir.join(crate::release::RELEASE_CACHE_FILENAME);

        let state = Arc::new(NodeState::with_persist(
            NetworkConfig::bootstrap("s".into(), "n1".into()),
            path,
        ));

        // No key (dev build): fail-closed — nothing accepted, nothing written.
        state.set_release_pubkey(None);
        assert!(!state.apply_release(Some(&ann)));
        assert!(state.snapshot_msg().release.is_none());
        assert!(!cache.exists(), "an unverified release must never be cached");

        // With the key: accepted, on the snapshot, cached, reloadable.
        state.set_release_pubkey(Some(pubkey));
        assert!(state.apply_release(Some(&ann)));
        assert_eq!(state.snapshot_msg().release.as_ref(), Some(&ann));
        assert!(cache.is_file());
        assert_eq!(crate::release::load_release_cache(&dir, Some(&pubkey)).as_ref(), Some(&ann));
        let j = serde_json::to_value(state.snapshot_msg()).unwrap();
        assert_eq!(j["release"]["payload"], json!(ann.payload));
        assert_eq!(j["release"]["sig"], json!(ann.sig));

        // Same version re-delivered by gossip: no-op, state untouched.
        assert!(!state.apply_release(Some(&ann)));
        assert_eq!(state.snapshot_msg().release.as_ref(), Some(&ann));
        // None incoming (peer without a release) never clears local state.
        assert!(!state.apply_release(None));
        assert_eq!(state.snapshot_msg().release.as_ref(), Some(&ann));

        // Tampered cache file: load refuses it (payload bytes re-verified).
        let mut tampered = ann.clone();
        tampered.payload = tampered.payload.replace("7340032", "7340033");
        assert_ne!(tampered.payload, ann.payload);
        crate::release::save_release_cache(&dir, &tampered).unwrap();
        assert!(crate::release::load_release_cache(&dir, Some(&pubkey)).is_none());
        // Same file, no key: refused too.
        crate::release::save_release_cache(&dir, &ann).unwrap();
        assert!(crate::release::load_release_cache(&dir, None).is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_release_without_persist_path_skips_cache() {
        // Plain in-memory state (tests, no persist_path) and a verified
        // release: accepted, nothing to write, no panic.
        let state = test_state();
        let key = release_key();
        state.set_release_pubkey(Some(key.verifying_key()));
        assert!(state.apply_release(Some(&release_announce(&key, "0.3.0"))));
    }

    #[test]
    fn release_propagates_through_snapshots_both_ways() {
        let key = release_key();
        let ann = release_announce(&key, "0.3.0");
        let a = test_state();
        let b = test_state();
        a.set_release_pubkey(Some(key.verifying_key()));
        b.set_release_pubkey(Some(key.verifying_key()));
        assert!(a.apply_release(Some(&ann)));

        // A's snapshot -> B (push and pull carry the same snapshot shape)
        let from_a = a.snapshot_msg();
        assert_eq!(from_a.release.as_ref(), Some(&ann));
        assert!(b.apply_release(from_a.release.as_ref()));
        assert_eq!(b.snapshot_msg().release, a.snapshot_msg().release);

        // And back: A already has this very announce — Same, no-op.
        assert!(!a.apply_release(b.snapshot_msg().release.as_ref()));
        assert_eq!(a.snapshot_msg().release.as_ref(), Some(&ann));
    }

    #[test]
    fn release_announce_survives_the_wire_as_signed_string() {
        let key = release_key();
        let mut msg = test_state().snapshot_msg();
        msg.release = Some(release_announce(&key, "0.3.0"));
        let wire = serde_json::to_string(&msg).unwrap();
        let back: GossipMessage = serde_json::from_str(&wire).unwrap();
        // The payload is a JSON *string*: escaping on the wire must not
        // alter its bytes, so the signature still verifies after the trip.
        assert_eq!(back.release, msg.release);
        let j = serde_json::to_value(&msg).unwrap();
        assert!(j["release"]["payload"].is_string());
        assert!(j["release"]["sig"].is_string());
        let ann = back.release.as_ref().expect("release came back");
        assert!(crate::release::verify_manifest(&ann.payload, &ann.sig, Some(&key.verifying_key())).is_ok());
    }

    #[tokio::test]
    async fn release_converges_over_live_push_pull_exchange() {
        // ONE round: A pushes (B's gossip handler = push merge), B replies
        // with its snapshot (A merges the reply = pull merge).
        let cfg_a = NetworkConfig::bootstrap("test-secret".into(), "node-1".into());
        let mut cfg_b = NetworkConfig::bootstrap("test-secret".into(), "node-2".into());
        cfg_b.self_id = 2;
        cfg_b.nodes[0].id = 2;
        cfg_b.recompute_hash();

        let key = release_key();
        let ann = release_announce(&key, "0.3.0");
        let state_a = Arc::new(NodeState::new(cfg_a));
        let state_b = Arc::new(NodeState::new(cfg_b));
        state_a.set_release_pubkey(Some(key.verifying_key()));
        state_b.set_release_pubkey(Some(key.verifying_key()));
        assert!(state_a.apply_release(Some(&ann)));
        assert!(state_b.snapshot_msg().release.is_none());

        let lb = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_b = lb.local_addr().unwrap().port();
        let sb = state_b.clone();
        tokio::spawn(async move { axum::serve(lb, router(sb)).await.unwrap() });

        {
            let mut g = state_a.cfg.write().unwrap();
            g.nodes.push(NodeEntry {
                id: 2,
                name: "node-2".into(),
                public_key: None,
                address: Some(format!("127.0.0.1:{port_b}")),
                ssh: None,
            });
            g.recompute_hash();
        }

        let res = gossip_round(&state_a, &NodeClient::new("test-secret".into(), 1)).await;
        assert!(res[0].1.is_some(), "gossip must succeed");
        // B took A's release through the push handler; A's merge of B's reply
        // (now carrying the same announce) is a Same no-op.
        assert_eq!(
            state_b.snapshot_msg().release.as_ref(),
            Some(&ann),
            "B must hold A's release after one round"
        );
        assert_eq!(state_a.snapshot_msg().release.as_ref(), Some(&ann));
    }

    // ---------- stage 8a: relstat through gossip ----------

    /// A full `relstat` for the tests: `running`, `have` and the wave as
    /// given, no attempt, the `wait_reason` as given.
    fn relstat_of(
        running: &str,
        have: &[&str],
        mode: crate::release::UpdateMode,
        wave: u32,
        wait_reason: Option<&str>,
    ) -> crate::release::NodeReleaseStatus {
        crate::release::NodeReleaseStatus {
            running: semver::Version::parse(running).unwrap(),
            have: have.iter().map(|v| semver::Version::parse(v).unwrap()).collect(),
            mode,
            wave,
            attempt: None,
            wait_reason: wait_reason.map(str::to_string),
        }
    }

    #[test]
    fn snapshot_msg_without_relstat_keeps_field_off_the_wire() {
        // A state that has not published (no update loop yet) must stay
        // byte-identical to a pre-8a snapshot: the key never appears.
        let state = test_state();
        let msg = state.snapshot_msg();
        assert!(msg.relstat.is_none());
        let j = serde_json::to_value(&msg).unwrap();
        assert!(j.get("relstat").is_none(), "skip rule keeps None off the wire");
        assert!(!serde_json::to_string(&msg).unwrap().contains("\"relstat\""));
    }

    #[test]
    fn snapshot_msg_carries_relstat() {
        let state = test_state();
        state.set_relstat(relstat_of(
            "0.3.0",
            &["0.2.0", "0.3.0"],
            crate::release::UpdateMode::Auto,
            1,
            Some("жду волну 0"),
        ));
        let msg = state.snapshot_msg();
        let rs = msg.relstat.as_ref().expect("relstat published");
        assert_eq!(rs.running, semver::Version::parse("0.3.0").unwrap());
        assert_eq!(rs.mode, crate::release::UpdateMode::Auto);
        assert_eq!(rs.wave, 1);
        assert!(rs.attempt.is_none());
        let j = serde_json::to_value(&msg).unwrap();
        assert_eq!(j["relstat"]["running"], "0.3.0");
        assert_eq!(j["relstat"]["have"].as_array().unwrap().len(), 2);
        assert_eq!(j["relstat"]["have"][0], "0.2.0");
        assert_eq!(j["relstat"]["wait_reason"], "жду волну 0");
        assert_eq!(j["relstat"]["mode"], "auto");
        assert_eq!(j["relstat"]["wave"], 1);
        assert!(j["relstat"].get("attempt").is_none(), "no attempt = no key");
        // the wire round trip keeps it whole
        let back: GossipMessage =
            serde_json::from_str(&serde_json::to_string(&msg).unwrap()).unwrap();
        assert_eq!(back.relstat, msg.relstat);
    }

    #[test]
    fn relstat_gossip_is_lenient() {
        // A NEWER binary gossiping another relstat shape — or plain garbage —
        // must not break topology exchange on this binary:
        // release::deserialize_relstat_gossip turns it into None, the rest
        // of the message parses as usual.
        for raw in [
            r#"{ "from": 2, "revision": 1, "nodes": [], "edges": [], "probes": [], "seen": [],
                 "relstat": "legacy" }"#,
            r#"{ "from": 2, "revision": 1, "nodes": [], "edges": [], "probes": [], "seen": [],
                 "relstat": { "wave": 1 } }"#,
        ] {
            let msg: GossipMessage =
                serde_json::from_str(raw).expect("undecodable relstat must not fail the message");
            assert!(msg.relstat.is_none(), "undecodable relstat degrades to None");
            assert_eq!(msg.from, 2, "the rest of the message is intact");
        }
    }

    #[test]
    fn apply_relstat_stores_latest_per_node_and_skips_self() {
        let state = test_state();
        let self_id = state.cfg.read().unwrap().self_id;
        let rs = relstat_of("0.3.0", &["0.3.0"], crate::release::UpdateMode::Auto, 1, Some("жду волну 0"));
        assert!(state.apply_relstat(2, Some(&rs)), "a new row");
        {
            let table = state.relstat_table.read().unwrap();
            assert_eq!(table.len(), 1);
            assert_eq!(table.get(&2).unwrap().status, rs);
        }
        // the same node with another reason: ONE row, the new one
        let rs2 = relstat_of("0.3.0", &["0.3.0"], crate::release::UpdateMode::Auto, 1, Some("жду волну 1"));
        assert!(state.apply_relstat(2, Some(&rs2)), "a changed row");
        assert!(!state.apply_relstat(2, Some(&rs2)), "the same row again is no change");
        {
            let table = state.relstat_table.read().unwrap();
            assert_eq!(table.len(), 1);
            assert_eq!(table.get(&2).unwrap().status, rs2);
        }
        // None — absent or undecodable — never touches the table
        assert!(!state.apply_relstat(2, None));
        assert!(!state.apply_relstat(9, None));
        {
            let table = state.relstat_table.read().unwrap();
            assert_eq!(table.len(), 1);
            assert_eq!(table.get(&2).unwrap().status, rs2);
            assert!(table.get(&9).is_none());
        }
        // own id is never stored, whatever the status
        assert!(!state.apply_relstat(self_id, Some(&rs)));
        {
            let table = state.relstat_table.read().unwrap();
            assert_eq!(table.len(), 1);
            assert!(table.get(&self_id).is_none());
        }
        // the view is sorted by id and carries `have`
        let peers = state.peer_relstats(crate::checks::chrono_pseudo::Ts::now().unix_ms());
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].node, "2");
        assert_eq!(peers[0].have, rs2.have);
    }

    #[test]
    fn peer_relstats_drops_stale_entries_and_sorts_by_id() {
        let state = test_state();
        let t0: u64 = 1_000_000;
        let rs7 = relstat_of("0.3.0", &["0.2.0", "0.3.0"], crate::release::UpdateMode::Auto, 0, None);
        let rs3 = relstat_of("0.2.0", &["0.2.0"], crate::release::UpdateMode::Manual, 9, None);
        // the receive time is set directly — the table is filled by hand,
        // 7 before 3 so that an insertion order would fail the sort check
        state.relstat_table.write().unwrap().insert(
            7,
            RelstatEntry { status: rs7.clone(), heard_at_ms: t0 },
        );
        state.relstat_table.write().unwrap().insert(
            3,
            RelstatEntry { status: rs3.clone(), heard_at_ms: t0 },
        );
        let peers = state.peer_relstats(t0 + RELSTAT_FRESH_MS);
        let ids: Vec<&str> = peers.iter().map(|p| p.node.as_str()).collect();
        assert_eq!(ids, vec!["3", "7"], "by id ascending; the boundary is still fresh");
        assert_eq!(peers[0].have, rs3.have, "have is carried into the view");
        assert_eq!(peers[1].have, rs7.have);
        assert_eq!(peers[1].running, rs7.running);
        assert_eq!(peers[1].wave, 0);
        assert!(
            state.peer_relstats(t0 + RELSTAT_FRESH_MS + 1).is_empty(),
            "a row older than the window is dropped"
        );
        // the rows are still in the table — only the reader filters
        assert_eq!(state.relstat_table.read().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn gossip_handler_stores_sender_relstat() {
        // the inbound merge site (transport::gossip handler) stores the
        // SENDER's row — keyed by `from`, not by a node named inside
        let state = test_state();
        let rs = relstat_of("0.3.0", &["0.3.0"], crate::release::UpdateMode::Auto, 1, None);
        let mut msg = test_state().snapshot_msg();
        msg.from = 2;
        msg.relstat = Some(rs.clone());
        let reply = gossip(State(state.clone()), Json(msg)).await;
        let table = state.relstat_table.read().unwrap();
        assert_eq!(table.len(), 1, "the sender's row, and only it");
        assert_eq!(table.get(&2).unwrap().status, rs);
        drop(table);
        let peers = state.peer_relstats(crate::checks::chrono_pseudo::Ts::now().unix_ms());
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].node, "2");
        assert_eq!(peers[0].have, vec![semver::Version::parse("0.3.0").unwrap()]);
        // this state published nothing: its own reply carries no relstat
        assert!(reply.0.relstat.is_none());
    }

    #[tokio::test]
    async fn relstat_reaches_peer_over_live_push_pull() {
        // ONE round: A pushes (B's gossip handler = push merge), B replies
        // with its snapshot (A merges the reply = pull merge).
        let cfg_a = NetworkConfig::bootstrap("test-secret".into(), "node-1".into());
        let mut cfg_b = NetworkConfig::bootstrap("test-secret".into(), "node-2".into());
        cfg_b.self_id = 2;
        cfg_b.nodes[0].id = 2;
        cfg_b.recompute_hash();

        let rs = relstat_of(
            "0.3.0",
            &["0.2.0", "0.3.0"],
            crate::release::UpdateMode::Auto,
            1,
            Some("жду волну 0"),
        );
        let state_a = Arc::new(NodeState::new(cfg_a));
        let state_b = Arc::new(NodeState::new(cfg_b));
        let a_id = state_a.cfg.read().unwrap().self_id;
        state_a.set_relstat(rs.clone());
        assert!(state_b.snapshot_msg().relstat.is_none());

        let lb = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_b = lb.local_addr().unwrap().port();
        let sb = state_b.clone();
        tokio::spawn(async move { axum::serve(lb, router(sb)).await.unwrap() });

        {
            let mut g = state_a.cfg.write().unwrap();
            g.nodes.push(NodeEntry {
                id: 2,
                name: "node-2".into(),
                public_key: None,
                address: Some(format!("127.0.0.1:{port_b}")),
                ssh: None,
            });
            g.recompute_hash();
        }

        let res = gossip_round(&state_a, &NodeClient::new("test-secret".into(), 1)).await;
        assert!(res[0].1.is_some(), "gossip must succeed");
        // B took A's relstat through the push handler, `have` included
        let now_ms = crate::checks::chrono_pseudo::Ts::now().unix_ms();
        let peers_b = state_b.peer_relstats(now_ms);
        assert_eq!(peers_b.len(), 1, "B must hold exactly A's row after one round");
        assert_eq!(peers_b[0].node, a_id.to_string());
        assert_eq!(peers_b[0].running, rs.running);
        assert_eq!(peers_b[0].have, rs.have);
        assert_eq!(peers_b[0].wave, 1);
        // A merged B's reply too — but B published nothing, so A has no row
        // (and never its own one)
        assert!(state_a.peer_relstats(now_ms).is_empty());
        assert!(state_a.relstat_table.read().unwrap().get(&a_id).is_none());
    }

    // ---------- M4.4-b: channel API (parent gate + bump) ----------

    fn delivery_ntfy(topic: &str, url: &str) -> DeliveryChannel {
        DeliveryChannel::Ntfy {
            url: url.into(),
            topic: topic.into(),
            priority_down: 4,
            priority_recovered: 3,
        }
    }

    #[test]
    fn channel_apply_rejects_non_parent() {
        // Start-up state: parent not elected yet (None) -> 409.
        let state = test_state();
        assert_eq!(
            channel_apply(&state, Some(delivery_ntfy("test-topic", "http://127.0.0.1:9999"))),
            Err(StatusCode::CONFLICT),
            "no elected parent yet => refuse"
        );
        // Another node is the parent -> 409 too.
        *state.parent.write().unwrap() = Some(2);
        assert_eq!(
            channel_apply(&state, Some(delivery_ntfy("test-topic", "http://127.0.0.1:9999"))),
            Err(StatusCode::CONFLICT),
            "this node is not the parent => refuse"
        );
        // Nothing leaked into the state through the refusals.
        assert_eq!(*state.channels.read().unwrap(), ChannelState::unknown());
    }

    #[test]
    fn channel_set_on_parent_applies_and_bumps() {
        let dir = std::env::temp_dir().join("em-channel-api-set-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("network.toml");
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(dir.join(crate::channels::CACHE_FILENAME));

        let state = Arc::new(NodeState::with_persist(
            NetworkConfig::bootstrap("s".into(), "n1".into()),
            path,
        ));
        // This node won the election.
        *state.parent.write().unwrap() = Some(1);

        let st = channel_apply(&state, Some(delivery_ntfy("test-topic", "http://127.0.0.1:9999")))
            .expect("parent accepts a set");
        assert_eq!(st.version, 1, "unknown(0) -> first set is version 1");
        assert_eq!(st.channel.as_ref().unwrap().to_ntfy_params().topic, "test-topic");
        assert_eq!(state.channels.read().unwrap().version, 1);
        assert_eq!(
            crate::channels::load_cache(&dir).version,
            1,
            "the API set refreshes channel.json like any merge"
        );

        // Second set: replace the channel at version 2 — the daemon,
        // not the operator, owns the monotonic bump.
        let st2 =
            channel_apply(&state, Some(delivery_ntfy("test-topic-2", "http://127.0.0.1:9998")))
                .expect("parent accepts a replace");
        assert_eq!(st2.version, 2);
        assert_eq!(
            state
                .channels
                .read()
                .unwrap()
                .channel
                .as_ref()
                .unwrap()
                .to_ntfy_params()
                .topic,
            "test-topic-2"
        );
    }

    #[test]
    fn channel_clear_sets_none_and_advances() {
        let state = test_state();
        *state.parent.write().unwrap() = Some(1);
        channel_apply(&state, Some(delivery_ntfy("test-topic", "http://127.0.0.1:9999"))).unwrap();
        let st = channel_apply(&state, None).expect("parent accepts a clear");
        assert_eq!(st.version, 2, "clear bumps the version like a set");
        assert_eq!(st.channel, None, "cleared = explicitly off, not unknown");
        // The cleared state rides gossip (version > 0), so peers turn
        // their pushes off too — asserted at the snapshot level.
        assert!(state.snapshot_msg().channels.is_some());
        assert!(state.snapshot_msg().channels.as_ref().unwrap().channel.is_none());
    }

    #[tokio::test]
    async fn channel_endpoint_auth_and_full_http_roundtrip() {
        // Route wiring + auth middleware + the client methods against
        // a real axum server: 401 without a token, 409 on a
        // non-parent, then set -> clear through NodeClient.
        let state = test_state();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = state.clone();
        tokio::spawn(async move { axum::serve(listener, router(srv)).await.unwrap() });
        let addr = format!("127.0.0.1:{port}");

        // No auth headers -> 401 (the middleware guards the route).
        let r = reqwest::Client::new()
            .post(format!("http://{addr}/api/channel"))
            .json(&serde_json::json!({"kind": "ntfy", "url": "http://127.0.0.1:9999", "topic": "test-topic"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401);

        let nc = NodeClient::new("test-secret".into(), 1);
        // Not the parent yet -> 409 with the explanatory body.
        let err = nc
            .set_channel(&addr, &delivery_ntfy("test-topic", "http://127.0.0.1:9999"))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("parent node"),
            "409 body must explain the parent gate: {err}"
        );

        // Win the election -> set + clear round-trip over HTTP.
        *state.parent.write().unwrap() = Some(1);
        let st = nc
            .set_channel(&addr, &delivery_ntfy("test-topic", "http://127.0.0.1:9999"))
            .await
            .unwrap();
        assert_eq!(st.version, 1);
        assert_eq!(state.channels.read().unwrap().version, 1, "HTTP set reached the state");
        let st = nc.clear_channel(&addr).await.unwrap();
        assert_eq!((st.version, st.channel), (2, None));
        assert_eq!(state.channels.read().unwrap().channel, None);
    }

    #[tokio::test]
    async fn docker_snapshots_converge_in_one_exchange_round() {
        // the client merge site (gossip_round) must merge the peer's
        // docker rows from its reply — same shape as the ssh matrix test
        let mut cfg_a = NetworkConfig::bootstrap("test-secret".into(), "node-1".into());
        let mut cfg_b = NetworkConfig::bootstrap("test-secret".into(), "node-2".into());
        cfg_b.self_id = 2;
        cfg_b.nodes[0].id = 2;
        cfg_a.recompute_hash();
        cfg_b.recompute_hash();

        let state_a = Arc::new(NodeState::new(cfg_a));
        let state_b = Arc::new(NodeState::new(cfg_b));

        state_a.record_own_docker_probe(docker_probe_of(1, 1_000, &["npm"]));
        state_b.record_own_docker_probe(docker_probe_of(2, 1_000, &["searxng", "tuwunel"]));

        let lb = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_b = lb.local_addr().unwrap().port();
        let sb = state_b.clone();
        tokio::spawn(async move { axum::serve(lb, router(sb)).await.unwrap() });

        {
            let mut g = state_a.cfg.write().unwrap();
            g.nodes.push(NodeEntry {
                id: 2,
                name: "node-2".into(),
                public_key: None,
                address: Some(format!("127.0.0.1:{port_b}")), ssh: None,
            });
            g.recompute_hash();
        }

        // ONE round: A pushes (B merges A's row), B replies (A merges B's)
        let client_a = NodeClient::new("test-secret".into(), 1);
        let res = gossip_round(&state_a, &client_a).await;
        assert!(res[0].1.is_some(), "gossip must succeed");

        for (state, label) in [(&state_a, "A"), (&state_b, "B")] {
            let t = state.docker.read().unwrap();
            assert_eq!(t.len(), 2, "{label} must hold both nodes' rows after one round");
            assert!(t.contains_key(&1), "{label} missing node-1 row");
            assert!(t.contains_key(&2), "{label} missing node-2 row");
        }
    }

    // ---------- M2.6 ssh dial merge ----------

    #[test]
    fn merge_node_entry_ssh_is_commutative() {
        let local = NodeEntry {
            id: 2,
            name: "n".into(),
            public_key: None,
            address: None,
            ssh: Some(crate::config::SshDial {
                host: "10.0.0.5".into(),
                port: 22,
                user: "root".into(),
                forward_host: None,
                forward_port: None,
            }),
        };
        let remote = NodeEntry {
            id: 2,
            name: "n".into(),
            public_key: None,
            address: None,
            ssh: Some(crate::config::SshDial {
                host: "10.0.0.9".into(),
                port: 2222,
                user: "op".into(),
                forward_host: None,
                forward_port: None,
            }),
        };
        let ab = merge_node_entry(&local, &remote);
        let ba = merge_node_entry(&remote, &local);
        assert_eq!(ab, ba, "merge must be commutative");
        assert_eq!(
            ab.ssh,
            Some(crate::config::SshDial { host: "10.0.0.9".into(), port: 2222, user: "root".into(), forward_host: None, forward_port: None }),
            "lexicographic max per field, numeric max for port"
        );

        // one-sided fill
        let none_ssh = NodeEntry { id: 2, name: "n".into(), public_key: None, address: None, ssh: None };
        assert_eq!(
            merge_node_entry(&none_ssh, &remote).ssh,
            Some(crate::config::SshDial { host: "10.0.0.9".into(), port: 2222, user: "op".into(), forward_host: None, forward_port: None })
        );
        assert_eq!(merge_node_entry(&none_ssh, &none_ssh).ssh, None);
    }

    // ---------- M2.5 parent election ----------

    fn wire_pair(state_a: &Arc<NodeState>, state_b: &Arc<NodeState>, port_a: u16, port_b: u16) {
        wire_pair_ids(state_a, 1, "node-1", state_b, 2, "node-2", port_a, port_b);
    }

    /// Push each side's entry for the other: A gets `id_b` at `port_b`,
    /// B gets `id_a` at `port_a`. The ids MUST match the peers' real
    /// `self_id` — gossip replies are identity-checked (`gossip_round`),
    /// so an entry that points at a node with another id is a permanent
    /// miss (and used to be silent false evidence).
    fn wire_pair_ids(
        state_a: &Arc<NodeState>,
        id_a: u32,
        name_a: &str,
        state_b: &Arc<NodeState>,
        id_b: u32,
        name_b: &str,
        port_a: u16,
        port_b: u16,
    ) {
        {
            let mut g = state_a.cfg.write().unwrap();
            g.nodes.push(NodeEntry {
                id: id_b,
                name: name_b.into(),
                public_key: None,
                address: Some(format!("127.0.0.1:{port_b}")), ssh: None,
            });
            g.recompute_hash();
        }
        let mut g = state_b.cfg.write().unwrap();
        g.nodes.push(NodeEntry {
            id: id_a,
            name: name_a.into(),
            public_key: None,
            address: Some(format!("127.0.0.1:{port_a}")), ssh: None,
        });
        g.recompute_hash();
    }

    async fn spawn_node_router(state: &Arc<NodeState>) -> u16 {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let s = state.clone();
        tokio::spawn(async move { axum::serve(l, router(s)).await.unwrap() });
        port
    }

    #[tokio::test]
    async fn two_nodes_agree_on_parent() {
        let mut cfg_a = NetworkConfig::bootstrap("test-secret".into(), "node-1".into());
        let mut cfg_b = NetworkConfig::bootstrap("test-secret".into(), "node-2".into());
        cfg_b.self_id = 2;
        cfg_b.nodes[0].id = 2;
        cfg_a.recompute_hash();
        cfg_b.recompute_hash();

        let state_a = Arc::new(NodeState::new(cfg_a));
        let state_b = Arc::new(NodeState::new(cfg_b));
        let port_a = spawn_node_router(&state_a).await;
        let port_b = spawn_node_router(&state_b).await;
        wire_pair(&state_a, &state_b, port_a, port_b);

        let client_a = NodeClient::new("test-secret".into(), 1);
        let client_b = NodeClient::new("test-secret".into(), 2);
        assert!(gossip_round(&state_a, &client_a).await[0].1.is_some());
        assert!(gossip_round(&state_b, &client_b).await[0].1.is_some());

        let now = crate::checks::chrono_pseudo::Ts::now().unix_ms();
        for state in [&state_a, &state_b] {
            let g = state.cfg.read().unwrap();
            let ev = state.evidence.read().unwrap();
            assert_eq!(
                crate::elector::elect(&g.nodes, &g.edges, &ev, now, crate::elector::T_DEAD_MS),
                Some(1),
                "both nodes must elect node-1 (lowest id, rule waived at N=2)"
            );
        }
    }

    #[tokio::test]
    async fn parent_death_re_elects_on_survivors() {
        // star: 1<->2, 1<->3; node-1 dies -> no alive-alive edge remains,
        // strict rule finds no candidate -> degraded fallback to lowest alive
        let mut cfg1 = NetworkConfig::bootstrap("s".into(), "n1".into());
        let mut cfg2 = NetworkConfig::bootstrap("s".into(), "n2".into());
        let mut cfg3 = NetworkConfig::bootstrap("s".into(), "n3".into());
        cfg2.self_id = 2;
        cfg3.self_id = 3;
        cfg2.nodes[0].id = 2;
        cfg3.nodes[0].id = 3;
        for c in [&mut cfg1, &mut cfg2, &mut cfg3] {
            c.recompute_hash();
        }
        let s1 = Arc::new(NodeState::new(cfg1));
        let s2 = Arc::new(NodeState::new(cfg2));
        let s3 = Arc::new(NodeState::new(cfg3));
        let p1 = spawn_node_router(&s1).await;
        let p2 = spawn_node_router(&s2).await;
        let p3 = spawn_node_router(&s3).await;
        wire_pair(&s1, &s2, p1, p2);
        wire_pair_ids(&s1, 1, "node-1", &s3, 3, "node-3", p1, p3);

        let c1 = NodeClient::new("s".into(), 1);
        assert!(gossip_round(&s1, &c1).await.iter().all(|(_, l)| l.is_some()));
        let c2 = NodeClient::new("s".into(), 2);
        let c3 = NodeClient::new("s".into(), 3);
        assert!(gossip_round(&s2, &c2).await[0].1.is_some());
        assert!(gossip_round(&s3, &c3).await[0].1.is_some());

        let now = crate::checks::chrono_pseudo::Ts::now().unix_ms();
        // before the crash: node-1 has two alive neighbors -> parent
        for s in [&s2, &s3] {
            let g = s.cfg.read().unwrap();
            let ev = s.evidence.read().unwrap();
            assert_eq!(crate::elector::elect(&g.nodes, &g.edges, &ev, now, crate::elector::T_DEAD_MS), Some(1));
        }

        // node-1 dies: its evidence goes stale on the survivors
        for s in [&s2, &s3] {
            let mut ev = s.evidence.write().unwrap();
            ev.insert(1, now - crate::elector::T_DEAD_MS - 1);
        }
        for s in [&s2, &s3] {
            let g = s.cfg.read().unwrap();
            let ev = s.evidence.read().unwrap();
            assert_eq!(
                crate::elector::elect(&g.nodes, &g.edges, &ev, now, crate::elector::T_DEAD_MS),
                Some(2),
                "survivors must re-elect: strict rule finds no candidate (no 2-3 edge), degraded fallback to lowest alive"
            );
        }
    }

    #[tokio::test]
    async fn root_redirects_to_elected_parent() {
        let mut cfg = NetworkConfig::bootstrap("s".into(), "n2".into());
        cfg.self_id = 2;
        cfg.nodes[0].id = 2;
        cfg.nodes.push(NodeEntry {
            id: 1,
            name: "n1".into(),
            public_key: None,
            address: Some("10.9.9.9:8687".into()), ssh: None,
        });
        cfg.recompute_hash();
        let state = Arc::new(NodeState::new(cfg));
        *state.parent.write().unwrap() = Some(1);

        let resp = root_redirect(State(state)).await;
        assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(
            resp.headers().get(axum::http::header::LOCATION).unwrap(),
            "http://10.9.9.9:8687/"
        );
    }

    #[test]
    fn gossip_without_seen_field_parses() {
        let raw = serde_json::json!({
            "from": 1, "revision": 1,
            "nodes": [{"id": 1, "name": "n1"}],
            "edges": []
        });
        let msg: GossipMessage = serde_json::from_value(raw).expect("pre-M2.5 wire must parse");
        assert!(msg.seen.is_empty());
        assert!(msg.probes.is_empty());
    }

    // ---------- M2.8: domain addressing ----------

    #[test]
    fn nodeclient_strips_accidental_scheme() {
        assert_eq!(strip_scheme("10.0.0.9:8687"), "10.0.0.9:8687");
        assert_eq!(strip_scheme("http://10.0.0.9:8687"), "10.0.0.9:8687");
        assert_eq!(strip_scheme("https://docs.example.internal:8687"), "docs.example.internal:8687");
        assert_eq!(strip_scheme("  http://h:1  "), "h:1");
        // untouched when no scheme: a domain address passes through verbatim
        assert_eq!(strip_scheme("docs.example.internal:8687"), "docs.example.internal:8687");
    }

    /// A stale/wrong `address` (pointing at a DIFFERENT node, or at
    /// ourselves via a copied loopback entry) must not mint liveness
    /// evidence for the intended peer: the reply's `from` is checked and
    /// the round counts as a miss. Nothing from the stranger is merged.
    #[tokio::test]
    async fn reply_from_wrong_node_is_not_evidence() {
        let mut cfg_a = NetworkConfig::bootstrap("test-secret".into(), "node-1".into());
        let mut cfg_b = NetworkConfig::bootstrap("test-secret".into(), "node-2".into());
        cfg_b.self_id = 2;
        cfg_b.nodes[0].id = 2;
        cfg_a.recompute_hash();
        cfg_b.recompute_hash();

        let state_a = Arc::new(NodeState::new(cfg_a));
        let state_b = Arc::new(NodeState::new(cfg_b));
        let lb = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_b = lb.local_addr().unwrap().port();
        let sb = state_b.clone();
        tokio::spawn(async move { axum::serve(lb, router(sb)).await.unwrap() });

        // A believes node 3 lives at node 2's address.
        {
            let mut g = state_a.cfg.write().unwrap();
            g.nodes.push(NodeEntry {
                id: 3,
                name: "node-3".into(),
                public_key: None,
                address: Some(format!("127.0.0.1:{port_b}")),
                ssh: None,
            });
            g.recompute_hash();
        }

        let res = gossip_round(&state_a, &NodeClient::new("test-secret".into(), 1)).await;
        assert_eq!(res, vec![(3, None)], "a wrong answerer is a miss");
        assert!(
            state_a.evidence.read().unwrap().get(&3).is_none(),
            "no liveness evidence for a peer that did not answer"
        );
        assert_eq!(
            state_a.cfg.read().unwrap().nodes.len(),
            2,
            "the stranger's config view was not merged"
        );
    }

    #[tokio::test]
    async fn gossip_round_converges_two_nodes_by_domain() {
        // Same shape as gossip_round_converges_two_nodes, but the addresses
        // are the NAME "localhost" instead of an IP literal — proving the
        // resolver path end-to-end: reqwest resolves the name at dial time
        // (getaddrinfo), nothing in the config layer parses it as an IP.
        let mut cfg_a = NetworkConfig::bootstrap("test-secret".into(), "node-1".into());
        let mut cfg_b = NetworkConfig::bootstrap("test-secret".into(), "node-2".into());
        cfg_b.self_id = 2;
        cfg_b.nodes[0].id = 2;
        cfg_a.recompute_hash();
        cfg_b.recompute_hash();

        let state_a = Arc::new(NodeState::new(cfg_a));
        let state_b = Arc::new(NodeState::new(cfg_b));

        let la = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lb = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_a = la.local_addr().unwrap().port();
        let port_b = lb.local_addr().unwrap().port();
        let sa = state_a.clone();
        tokio::spawn(async move { axum::serve(la, router(sa)).await.unwrap() });
        let sb = state_b.clone();
        tokio::spawn(async move { axum::serve(lb, router(sb)).await.unwrap() });

        {
            let mut g = state_a.cfg.write().unwrap();
            g.nodes.push(NodeEntry {
                id: 2,
                name: "node-2".into(),
                public_key: None,
                address: Some(format!("localhost:{port_b}")), ssh: None,
            });
            g.recompute_hash();
        }
        {
            let mut g = state_b.cfg.write().unwrap();
            g.nodes.push(NodeEntry {
                id: 1,
                name: "node-1".into(),
                public_key: None,
                address: Some(format!("localhost:{port_a}")), ssh: None,
            });
            g.recompute_hash();
        }

        let client_a = NodeClient::new("test-secret".into(), 1);
        let res = gossip_round(&state_a, &client_a).await;
        assert_eq!(res.len(), 1);
        assert!(res[0].1.is_some(), "gossip by domain name should succeed");
        assert_eq!(state_a.cfg.read().unwrap().nodes.len(), 2);

        let client_b = NodeClient::new("test-secret".into(), 2);
        let res_b = gossip_round(&state_b, &client_b).await;
        assert!(res_b[0].1.is_some());
        assert_eq!(state_b.cfg.read().unwrap().nodes.len(), 2);
        assert!(
            state_b
                .cfg
                .read()
                .unwrap()
                .edges
                .iter()
                .any(|e| e.a == 1 && e.b == 2 && e.latency_ms.is_some()),
            "latency measured over the name-dialed path"
        );
    }

    #[tokio::test]
    async fn root_redirect_accepts_domain_address() {
        let mut cfg = NetworkConfig::bootstrap("s".into(), "n2".into());
        cfg.self_id = 2;
        cfg.nodes[0].id = 2;
        cfg.nodes.push(NodeEntry {
            id: 1,
            name: "n1".into(),
            public_key: None,
            address: Some("docs.example.internal:8687".into()), ssh: None,
        });
        cfg.recompute_hash();
        let state = Arc::new(NodeState::new(cfg));
        *state.parent.write().unwrap() = Some(1);

        let resp = root_redirect(State(state)).await;
        assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(
            resp.headers().get(axum::http::header::LOCATION).unwrap(),
            "http://docs.example.internal:8687/"
        );
    }

    // ---------- M2.8: forward-jump field merge ----------

    #[test]
    fn merge_node_entry_ssh_forward_fields_are_commutative() {
        let plain = crate::config::SshDial {
            host: "10.0.0.9".into(),
            port: 2222,
            user: "op".into(),
            forward_host: None,
            forward_port: None,
        };
        let jumped = crate::config::SshDial {
            host: "10.0.0.5".into(),
            port: 22,
            user: "root".into(),
            forward_host: Some("vps2.example.org".into()),
            forward_port: Some(8687),
        };
        let mk = |ssh| NodeEntry {
            id: 2,
            name: "n".into(),
            public_key: None,
            address: None,
            ssh: Some(ssh),
        };
        let a = mk(plain.clone());
        let b = mk(jumped.clone());

        let ab = merge_node_entry(&a, &b);
        let ba = merge_node_entry(&b, &a);
        assert_eq!(ab, ba, "forward-field merge must be commutative");
        // one-sided fill wins over None (admin intent union)
        assert_eq!(
            ab.ssh,
            Some(crate::config::SshDial {
                host: "10.0.0.9".into(),
                port: 2222,
                user: "root".into(),
                forward_host: Some("vps2.example.org".into()),
                forward_port: Some(8687),
            })
        );

        // conflicting forward fields resolve to the max, still commutative
        let other_jump = mk(crate::config::SshDial {
            host: "10.0.0.5".into(),
            port: 22,
            user: "root".into(),
            forward_host: Some("aaa.example.org".into()),
            forward_port: Some(9999),
        });
        let x = merge_node_entry(&b, &other_jump);
        let y = merge_node_entry(&other_jump, &b);
        assert_eq!(x, y);
        assert_eq!(x.ssh.as_ref().unwrap().forward_host.as_deref(), Some("vps2.example.org"));
        assert_eq!(x.ssh.as_ref().unwrap().forward_port, Some(9999));

        // legacy entries merge unchanged (forward stays None)
        let none_ssh = NodeEntry { id: 2, name: "n".into(), public_key: None, address: None, ssh: None };
        assert_eq!(
            merge_node_entry(&none_ssh, &mk(plain)).ssh,
            Some(crate::config::SshDial {
                host: "10.0.0.9".into(),
                port: 2222,
                user: "op".into(),
                forward_host: None,
                forward_port: None,
            })
        );
    }
    // ---------- M3.7: liveness events from the gossip loop ----------

    fn read_events(path: &std::path::Path) -> Vec<crate::events::Event> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }

    #[tokio::test]
    async fn gossip_loop_records_peer_death_as_event() {
        // Node-2 lives in its OWN runtime (m27 lesson: aborting an
        // axum::serve task is not a kill — pooled connections keep
        // answering); kill = shutdown_timeout(0), every socket drops at
        // once. Node-1 (this test's runtime) runs the REAL gossip loop
        // with the M3.7 recorder wired to a tempdir JSONL.
        let lb = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_b = lb.local_addr().unwrap().port();
        let rt_b = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let mut cfg_b = NetworkConfig::bootstrap("test-secret".into(), "node-2".into());
        cfg_b.self_id = 2;
        cfg_b.nodes[0].id = 2;
        cfg_b.recompute_hash();
        let state_b = Arc::new(NodeState::new(cfg_b));
        rt_b.spawn(async move {
            axum::serve(lb, router(state_b)).await.unwrap();
        });

        // interval 1s -> t_dead 3s; recorder threshold 2 -> down after
        // the 2nd stale observation, i.e. ~3s (stale) + 2 rounds.
        let mut cfg_a = NetworkConfig::bootstrap("test-secret".into(), "node-1".into());
        cfg_a.net.gossip_interval_secs = 1;
        cfg_a.net.flap_fail_threshold = 2;
        cfg_a.nodes.push(NodeEntry {
            id: 2,
            name: "node-2".into(),
            public_key: None,
            address: Some(format!("127.0.0.1:{port_b}")),
            ssh: None,
        });
        cfg_a.recompute_hash();
        let state_a = Arc::new(NodeState::new(cfg_a));

        let dir = std::env::temp_dir().join(format!("em-m37b-gossip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let events_path = dir.join("events.jsonl");
        state_a.enable_events_log(events_path.clone());

        spawn_gossip_loop(state_a.clone());

        // Healthy phase: rounds succeed, evidence stays fresh — the
        // baseline observation is silent, no events may appear.
        tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
        assert!(
            read_events(&events_path).is_empty(),
            "healthy peer must not produce events: {:?}",
            read_events(&events_path)
        );

        // Kill node-2; evidence freezes. Staleness needs t_dead (3s),
        // then a 2nd stale round confirms down — poll with a deadline.
        rt_b.shutdown_timeout(std::time::Duration::from_millis(0));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(25);
        loop {
            let evs = read_events(&events_path);
            if evs
                .iter()
                .any(|e| e.target == "node:2" && e.change == crate::events::EventChange::Down)
            {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "node:2 down event never arrived, events: {evs:?}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }

        // Exactly one event: repeated stale rounds stay silent while
        // down (fails pinned at the threshold until recovery).
        let evs = read_events(&events_path);
        assert_eq!(evs.len(), 1, "expected exactly one event, got: {evs:?}");
        assert_eq!(evs[0].target, "node:2");
    }

    // ---------- stage 4: release pull (GET /api/release/bin + client) ----------

    /// A node with a persist dir and a `releases/0.3.0/echoeye` stub (70 KB,
    /// crosses the 64 KiB stream buffer) behind a live router. Returns
    /// (node dir, state, `127.0.0.1:<port>`, file bytes).
    async fn release_serving_node(tag: &str) -> (PathBuf, Arc<NodeState>, String, Vec<u8>) {
        let dir = std::env::temp_dir().join(format!("em-release-node-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let state = Arc::new(NodeState::with_persist(
            NetworkConfig::bootstrap("test-secret".into(), "n1".into()),
            dir.join("network.toml"),
        ));
        let body: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
        let vdir = dir.join("releases").join("0.3.0");
        std::fs::create_dir_all(&vdir).unwrap();
        std::fs::write(vdir.join("echoeye"), &body).unwrap();
        let port = spawn_node_router(&state).await;
        (dir, state, format!("127.0.0.1:{port}"), body)
    }

    /// A fresh empty dir for the downloading side.
    fn release_download_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("em-release-dl-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A manifest artifact stub describing exactly the bytes in `body` —
    /// what the updater takes from the verified manifest.
    fn artifact_for(body: &[u8]) -> crate::release::PlatformArtifact {
        use sha2::Digest;
        crate::release::PlatformArtifact {
            target: crate::release::current_target(),
            file: "echoeye".into(),
            size: body.len() as u64,
            sha256: hex::encode(sha2::Sha256::digest(body)),
            min_runner: "0.3.0".into(),
        }
    }

    /// A source with a direct address, or an ssh-only one (no address).
    fn release_source(
        id: u32,
        address: Option<&str>,
        seen_at_ms: Option<u64>,
        is_parent: bool,
    ) -> ReleaseSource {
        let ssh = if address.is_none() {
            Some(crate::config::SshDial {
                host: "peer".into(),
                port: 22,
                user: "root".into(),
                forward_host: None,
                forward_port: None,
            })
        } else {
            None
        };
        ReleaseSource {
            id,
            address: address.map(str::to_string),
            ssh,
            seen_at_ms,
            is_parent,
        }
    }

    #[tokio::test]
    async fn release_bin_serves_file_behind_auth_with_strict_version() {
        let dir = release_download_dir("serve");
        let state = Arc::new(NodeState::with_persist(
            NetworkConfig::bootstrap("test-secret".into(), "n1".into()),
            dir.join("network.toml"),
        ));
        let port = spawn_node_router(&state).await;
        let addr = format!("127.0.0.1:{port}");
        let nc = NodeClient::new("test-secret".into(), 1);
        let url = format!("http://{addr}/api/release/bin?version=0.3.0");

        // Nothing on disk yet -> 404 (with valid auth).
        let r = nc.http.get(&url).headers(nc.auth_headers()).send().await.unwrap();
        assert_eq!(r.status(), 404);
        assert!(r.text().await.unwrap().contains("not available here"));

        let body: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
        let vdir = dir.join("releases").join("0.3.0");
        std::fs::create_dir_all(&vdir).unwrap();
        std::fs::write(vdir.join("echoeye"), &body).unwrap();

        // No auth headers -> 401 (the middleware guards the route).
        let r = reqwest::Client::new().get(&url).send().await.unwrap();
        assert_eq!(r.status(), 401);

        // With auth -> 200, content-length = size, byte-exact body.
        let r = nc.http.get(&url).headers(nc.auth_headers()).send().await.unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(
            r.headers().get("content-length").and_then(|v| v.to_str().ok()),
            Some(body.len().to_string().as_str())
        );
        assert_eq!(
            r.headers().get("content-type").and_then(|v| v.to_str().ok()),
            Some("application/octet-stream")
        );
        let got = r.bytes().await.unwrap();
        assert_eq!(got.as_ref(), body.as_slice());

        // Unknown version -> 404.
        let r = nc
            .http
            .get(format!("http://{addr}/api/release/bin?version=0.4.0"))
            .headers(nc.auth_headers())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 404);

        // Traversal / non-semver -> 400, never a file read.
        for v in ["..%2F..%2Fetc", "v0.3.0", "..", ""] {
            let r = nc
                .http
                .get(format!("http://{addr}/api/release/bin?version={v}"))
                .headers(nc.auth_headers())
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 400, "version={v:?}");
        }

        // A node without a persist dir has no release storage: 404.
        let bare = test_state();
        let bare_port = spawn_node_router(&bare).await;
        let r = nc
            .http
            .get(format!("http://127.0.0.1:{bare_port}/api/release/bin?version=0.3.0"))
            .headers(nc.auth_headers())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 404);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fetch_release_bin_downloads_verifies_and_installs() {
        let (dir_a, _state_a, addr_a, body) = release_serving_node("fetch-ok").await;
        let dir_b = release_download_dir("fetch-ok");
        let artifact = artifact_for(&body);
        let nc = NodeClient::new("test-secret".into(), 2);

        let got = nc.fetch_release_bin(&addr_a, "0.3.0", &artifact, &dir_b).await.unwrap();
        let expected = dir_b.join("releases").join("0.3.0").join("echoeye");
        assert_eq!(got, expected);
        assert_eq!(std::fs::read(&expected).unwrap(), body);
        assert!(
            !dir_b.join("releases").join("0.3.0").join("echoeye.part").exists(),
            ".part renamed away"
        );
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&expected).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o755, "installed binary is executable, mode {mode:o}");
        }

        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    #[tokio::test]
    async fn fetch_release_bin_rejects_wrong_size_and_wrong_hash() {
        let (dir_a, _state_a, addr_a, body) = release_serving_node("fetch-bad").await;
        let dir_b = release_download_dir("fetch-bad");
        let good = artifact_for(&body);
        let nc = NodeClient::new("test-secret".into(), 2);
        let installed = dir_b.join("releases").join("0.3.0").join("echoeye");
        let part = dir_b.join("releases").join("0.3.0").join("echoeye.part");

        // (1) the manifest says the file is one byte shorter than the source
        //     sends -> stream cut on the extra byte, nothing installed
        let mut stub = good.clone();
        stub.size = body.len() as u64 - 1;
        let err = nc.fetch_release_bin(&addr_a, "0.3.0", &stub, &dir_b).await.unwrap_err();
        assert!(matches!(&err, FetchFail::BadSource(_)), "{err:?}");
        assert!(err.to_string().contains("exceeds"), "{err}");
        assert!(!part.exists(), "no .part left");
        assert!(!installed.exists(), "nothing installed");

        // (2) size right, sha256 from another file -> hash mismatch
        let mut stub = good.clone();
        stub.sha256 = "00".repeat(32);
        let err = nc.fetch_release_bin(&addr_a, "0.3.0", &stub, &dir_b).await.unwrap_err();
        assert!(matches!(&err, FetchFail::BadSource(_)), "{err:?}");
        assert!(err.to_string().contains("sha256 mismatch"), "{err}");
        assert!(!part.exists(), "no .part left");
        assert!(!installed.exists(), "nothing installed");

        // (3) the source does not have that version -> HTTP 404 -> BadSource
        let err = nc.fetch_release_bin(&addr_a, "0.4.0", &good, &dir_b).await.unwrap_err();
        assert!(
            matches!(&err, FetchFail::BadSource(s) if s.contains("HTTP 404")),
            "{err:?}"
        );
        assert!(!dir_b.join("releases").join("0.4.0").exists(), "no dir for a version never fetched");

        // (4) a non-semver version is refused on the client before any request
        let err = nc.fetch_release_bin(&addr_a, "../x", &good, &dir_b).await.unwrap_err();
        assert!(
            matches!(&err, FetchFail::Local(s) if s.contains("bad release version")),
            "{err:?}"
        );
        assert!(!dir_b.join("releases").join("x").exists());

        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    #[tokio::test]
    async fn fetch_release_rotates_sources_with_limit_of_three() {
        let (dir_a, state_a, addr_a, body) = release_serving_node("fetch-rotate").await;
        let artifact = artifact_for(&body);
        let nc = NodeClient::new("test-secret".into(), 2);
        // Port 1 on loopback: an immediate connection refused, no timeout wait.
        let dead = release_source(9, Some("127.0.0.1:1"), None, false);
        let live = release_source(1, Some(addr_a.as_str()), None, false);

        // dead first, live second -> the file arrives
        let dir_b = release_download_dir("fetch-rotate-ok");
        let got = nc
            .fetch_release(&state_a, vec![dead.clone(), live.clone()], "0.3.0", &artifact, &dir_b)
            .await
            .unwrap();
        assert_eq!(std::fs::read(&got).unwrap(), body);

        // three dead sources ahead -> the limit of 3 stops before the live one
        let dir_c = release_download_dir("fetch-rotate-limit");
        let err = nc
            .fetch_release(
                &state_a,
                vec![dead.clone(), dead.clone(), dead.clone(), live.clone()],
                "0.3.0",
                &artifact,
                &dir_c,
            )
            .await
            .unwrap_err();
        assert!(matches!(&err, FetchFail::Transport(_)), "{err:?}");
        let msg = err.to_string();
        assert!(msg.contains("all 3 sources failed"), "{msg}");
        assert!(msg.contains("#9"), "{msg}");
        assert!(!dir_c.join("releases").exists(), "nothing written to disk");

        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
        let _ = std::fs::remove_dir_all(&dir_c);
    }

    #[test]
    fn release_sources_ordered_parent_address_ssh_only_freshness() {
        let s1 = release_source(1, Some("10.0.0.1:1"), Some(100), false);
        let s2 = release_source(2, None, Some(999), false); // ssh-only, freshest
        let s3 = release_source(3, None, None, true); // parent, ssh-only, never seen
        let s4 = release_source(4, Some("10.0.0.4:4"), Some(200), false);
        let s5 = release_source(5, Some("10.0.0.5:5"), Some(100), false); // same evidence as s1
        let s6 = release_source(6, None, Some(50), false);
        let ids: Vec<u32> = order_release_sources(vec![s1, s2, s3, s4, s5, s6])
            .iter()
            .map(|s| s.id)
            .collect();
        // parent (3) -> addressed by freshness desc (4, 1, 5; 1 before 5 = stable)
        // -> ssh-only by freshness (2, 6); never-seen would go last in its group.
        assert_eq!(ids, vec![3, 4, 1, 5, 2, 6]);

        // Two parents: the addressed one goes first (direct HTTP before a tunnel);
        // only fully equal sources keep their incoming order.
        let p1 = release_source(11, None, None, true);
        let p2 = release_source(12, Some("x:1"), Some(1), true);
        let ids: Vec<u32> = order_release_sources(vec![p1, p2]).iter().map(|s| s.id).collect();
        assert_eq!(ids, vec![12, 11]);

        // Fully equal sources (same address, same freshness) keep their incoming order.
        let e1 = release_source(21, Some("y:1"), Some(7), false);
        let e2 = release_source(22, Some("y:1"), Some(7), false);
        let ids: Vec<u32> = order_release_sources(vec![e1, e2]).iter().map(|s| s.id).collect();
        assert_eq!(ids, vec![21, 22]);

        // Empty list is fine.
        assert!(order_release_sources(Vec::new()).is_empty());
    }

    // ---------- Stage 7a: update settings over HTTP ----------

    /// A persisting node whose `<tmp>/em-updapi-<name>-<pid>/network.toml`
    /// is on disk (there is something to compare byte-for-byte); the test
    /// removes the dir at the end.
    fn update_api_node(name: &str) -> (Arc<NodeState>, PathBuf) {
        let dir = std::env::temp_dir().join(format!("em-updapi-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = NetworkConfig::bootstrap("test-secret".into(), "n1".into());
        let path = dir.join("network.toml");
        cfg.save(&path).unwrap();
        (Arc::new(NodeState::with_persist(cfg, path)), dir)
    }

    /// Serve `router(state)` on a random loopback port; returns its address.
    async fn serve_update_api(state: &Arc<NodeState>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = state.clone();
        tokio::spawn(async move { axum::serve(listener, router(srv)).await.unwrap() });
        format!("127.0.0.1:{port}")
    }

    /// Authorized `POST` of a JSON body, as a node's own CLI sends it.
    async fn post_authorized(
        client: &NodeClient,
        addr: &str,
        route: &str,
        body: &serde_json::Value,
    ) -> reqwest::Response {
        client
            .http
            .post(format!("http://{addr}{route}"))
            .headers(client.auth_headers())
            .json(body)
            .send()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn release_mode_endpoint_writes_update_toml_and_keeps_network_toml_intact() {
        // The stage-7 criterion of DECISIONS §9: a mode change lands in
        // update.toml, and a persist (what a gossip round does after a
        // merge) leaves network.toml byte-for-byte what it was.
        let (state, dir) = update_api_node("mode");
        let network = dir.join("network.toml");
        let before = std::fs::read(&network).unwrap();
        let client = NodeClient::new("test-secret".into(), 1);
        let addr = serve_update_api(&state).await;

        // No token -> the middleware guards the route, nothing is written.
        let r = reqwest::Client::new()
            .post(format!("http://{addr}/api/release/mode"))
            .json(&json!({"mode": "staged"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401);
        assert!(!crate::release::update_config_path(&dir).exists());

        let r = post_authorized(&client, &addr, "/api/release/mode", &json!({"mode": "staged"})).await;
        assert!(r.status().is_success(), "{}", r.status());
        let cfg: crate::release::UpdateConfig = r.json().await.unwrap();
        assert_eq!(cfg.mode, crate::release::UpdateMode::Staged);
        assert_eq!(cfg.pin, None);

        let update = crate::release::update_config_path(&dir);
        assert!(update.is_file(), "update.toml must appear next to network.toml");
        assert_eq!(
            crate::release::load_update_config(&dir).config.mode,
            crate::release::UpdateMode::Staged
        );
        let update_before = std::fs::read(&update).unwrap();

        state.persist();
        assert_eq!(std::fs::read(&network).unwrap(), before, "network.toml must stay byte-identical");
        assert_eq!(
            std::fs::read(&update).unwrap(),
            update_before,
            "persist must not rewrite update.toml"
        );
        assert_eq!(state.update_config().mode, crate::release::UpdateMode::Staged);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn release_pin_endpoint_sets_and_clears_pin() {
        let (state, dir) = update_api_node("pin");
        let client = NodeClient::new("test-secret".into(), 1);
        let addr = serve_update_api(&state).await;
        let file = crate::release::update_config_path(&dir);

        let r = post_authorized(&client, &addr, "/api/release/pin", &json!({"pin": "0.3.0"})).await;
        assert!(r.status().is_success(), "{}", r.status());
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.contains("pin = \"0.3.0\""), "{text}");
        assert_eq!(state.update_config().pin, Some(semver::Version::parse("0.3.0").unwrap()));
        assert_eq!(
            state.update_config().mode,
            crate::release::UpdateMode::Manual,
            "a pin leaves the mode alone"
        );

        let r = post_authorized(&client, &addr, "/api/release/pin", &json!({"pin": null})).await;
        assert!(r.status().is_success(), "{}", r.status());
        let cfg: crate::release::UpdateConfig = r.json().await.unwrap();
        assert_eq!(cfg.pin, None);
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(!text.contains("pin"), "a cleared pin leaves no pin line: {text}");
        assert_eq!(state.update_config().pin, None);

        // An empty object clears the pin as well.
        let r = post_authorized(&client, &addr, "/api/release/pin", &json!({"pin": "0.3.0"})).await;
        assert!(r.status().is_success());
        assert_eq!(state.update_config().pin, Some(semver::Version::parse("0.3.0").unwrap()));
        let r = post_authorized(&client, &addr, "/api/release/pin", &json!({})).await;
        assert!(r.status().is_success());
        assert_eq!(state.update_config().pin, None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn release_mode_endpoint_rejects_bad_body_and_keeps_previous_config() {
        let (state, dir) = update_api_node("bad-body");
        let client = NodeClient::new("test-secret".into(), 1);
        let addr = serve_update_api(&state).await;

        // Start from a non-default config so "unchanged" is a real check.
        let r = post_authorized(&client, &addr, "/api/release/mode", &json!({"mode": "auto"})).await;
        assert!(r.status().is_success());
        let before = state.update_config();
        assert_eq!(before.mode, crate::release::UpdateMode::Auto);
        let file_before = std::fs::read(crate::release::update_config_path(&dir)).unwrap();

        for body in [
            json!({"mode": "off"}),
            json!({"mode": 1}),
            json!({}),
            json!("manual"),
            json!([1]),
        ] {
            let r = post_authorized(&client, &addr, "/api/release/mode", &body).await;
            assert_eq!(r.status(), 400, "{body} must be a 400, got {}", r.status());
            assert_eq!(state.update_config(), before, "{body} must not change the settings");
        }
        // A bad pin is rejected the same way; pin and mode untouched.
        for body in [json!({"pin": "not-a-version"}), json!({"pin": 1})] {
            let r = post_authorized(&client, &addr, "/api/release/pin", &body).await;
            assert_eq!(r.status(), 400, "{body} must be a 400, got {}", r.status());
            assert_eq!(state.update_config(), before, "{body} must not change the settings");
        }
        assert_eq!(
            std::fs::read(crate::release::update_config_path(&dir)).unwrap(),
            file_before,
            "rejected requests must not touch update.toml"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Stage 8c-1: `/api/health` carries the `release` block only once the
    /// update loop has published a `relstat` — before that the key is absent
    /// (not null), as on a legacy node; the five old keys stay as they were.
    #[tokio::test]
    async fn health_carries_release_block_only_once_published() {
        let state = test_state();
        let before = health(State(state.clone())).await.0;
        assert_eq!(before["status"], "ok");
        assert!(
            before.get("release").is_none(),
            "no block before the loop publishes"
        );
        assert_eq!(before.as_object().unwrap().len(), 5, "the five old keys only");

        state.set_relstat(relstat_of(
            "0.3.0",
            &["0.3.0"],
            crate::release::UpdateMode::Auto,
            0,
            None,
        ));
        state.set_own_update(crate::release::UpdateState::new(0));
        let after = health(State(state.clone())).await.0;
        let key_id = crate::release::baked_pubkey_or_none().map(|k| crate::release::key_id(&k));
        assert_eq!(after["release"]["running"], "0.3.0");
        assert_eq!(after["release"]["state"], "idle");
        assert_eq!(after["release"]["mode"], "auto");
        assert_eq!(after["release"]["have"], json!(["0.3.0"]));
        assert_eq!(after["release"]["key_id"], json!(key_id));
        assert_eq!(after["status"], "ok");
        assert_eq!(after["version"], env!("CARGO_PKG_VERSION"));
        for key in ["status", "version", "node", "revision", "parent"] {
            assert!(after.get(key).is_some(), "{key} is still there");
        }
        assert_eq!(after.as_object().unwrap().len(), 6, "five old keys + release");
    }

    /// Stage 8c-1: `GET /api/release/status` answers only with the wire
    /// token: before the loop publishes anything `own` is null and `nodes`
    /// is empty; after `set_relstat` + `set_own_update` the own row appears.
    #[tokio::test]
    async fn release_status_route_answers_only_with_auth() {
        let (state, dir) = update_api_node("relstatus");
        let client = NodeClient::new("test-secret".into(), 1);
        let addr = serve_update_api(&state).await;
        let url = format!("http://{addr}/api/release/status");

        // No headers -> the middleware guards the route.
        let r = client.http.get(&url).send().await.unwrap();
        assert!(
            !r.status().is_success(),
            "no token must not be a success, got {}",
            r.status()
        );

        let r = client
            .http
            .get(&url)
            .headers(client.auth_headers())
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success(), "{}", r.status());
        let report: serde_json::Value = r.json().await.unwrap();
        assert!(report["own"].is_null(), "nothing published yet");
        assert_eq!(report["nodes"], json!([]));
        assert_eq!(report["latest"], serde_json::Value::Null);
        assert_eq!(report["behind_count"], 0);
        assert_eq!(report["failed_count"], 0);

        state.set_relstat(relstat_of(
            "0.3.0",
            &["0.3.0"],
            crate::release::UpdateMode::Auto,
            0,
            None,
        ));
        state.set_own_update(crate::release::UpdateState::new(0));
        let r = client
            .http
            .get(&url)
            .headers(client.auth_headers())
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success(), "{}", r.status());
        let report: serde_json::Value = r.json().await.unwrap();
        assert!(!report["own"].is_null(), "the own block is published");
        assert_eq!(report["own"]["running"], "0.3.0");
        assert_eq!(report["own"]["state"], "idle");
        let nodes = report["nodes"].as_array().unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0]["id"], 1);
        assert_eq!(nodes[0]["is_self"], true);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Stage 8c-1: `NodeClient::release_status` deserialises the route's
    /// report — zero counters before, the own block after a publication.
    #[tokio::test]
    async fn node_client_release_status_fetches_report() {
        let (state, dir) = update_api_node("relstatus-client");
        let client = NodeClient::new("test-secret".into(), 1);
        let addr = serve_update_api(&state).await;

        let report = client.release_status(&addr).await.unwrap();
        assert_eq!(report.behind_count, 0);
        assert_eq!(report.failed_count, 0);
        assert!(report.own.is_none(), "nothing published yet");
        assert!(report.nodes.is_empty(), "no own row without a block");

        state.set_relstat(relstat_of(
            "0.3.0",
            &["0.3.0"],
            crate::release::UpdateMode::Auto,
            0,
            None,
        ));
        state.set_own_update(crate::release::UpdateState::new(0));
        let report = client.release_status(&addr).await.unwrap();
        assert_eq!(
            report.own.as_ref().unwrap().running,
            semver::Version::parse("0.3.0").unwrap()
        );
        assert_eq!(report.nodes.len(), 1);
        assert_eq!(report.nodes[0].id, 1);
        assert!(report.nodes[0].is_self);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 8d: the report's legacy rows use the fresh clarified versions only —
    /// an answer turns «legacy (<0.3.0)» into «0.2.0 (legacy)»; a failed
    /// ask and an aged-out answer leave the generic text.
    #[test]
    fn legacy_versions_feed_the_report_rows() {
        let state = test_state();
        let mut cfg = state.cfg.write().unwrap();
        for id in [2u32, 3, 4] {
            cfg.nodes.push(crate::config::NodeEntry {
                id,
                name: format!("legacy-{id}"),
                public_key: None,
                address: Some(format!("127.0.0.1:{id}")),
                ssh: None,
            });
        }
        cfg.recompute_hash();
        drop(cfg);
        let now_ms = 1_000_000u64;
        state.set_legacy_version(2, Some("0.2.0".into()), now_ms);
        state.set_legacy_version(3, None, now_ms);
        state.set_legacy_version(4, Some("0.2.1".into()), now_ms - LEGACY_VERSION_TTL_MS - 1);
        let fresh = state.legacy_version_entries(now_ms);
        assert_eq!(fresh.len(), 2, "the aged-out row is gone, the failed ask stays as a marker");
        assert!(fresh[&3].version.is_none());
        let versions = state.legacy_versions(now_ms);
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[&2], "0.2.0");
        let report = crate::release::release_report(&state, now_ms, &versions);
        let row = |id: u32| report.nodes.iter().find(|r| r.id == id).unwrap();
        assert_eq!(row(2).version, "0.2.0 (legacy)");
        assert_eq!(row(3).version, "legacy (<0.3.0)");
        assert_eq!(row(4).version, "legacy (<0.3.0)");
        assert!(row(2).legacy && row(3).legacy && row(4).legacy);
    }

    // ---------- Stage 9-1: operator commands over HTTP ----------

    /// A restart runner that never runs `systemctl`: a loop started by a
    /// test must not touch a real unit even if a command asks for it.
    fn noop_restart_runner() -> crate::release::RestartRunner {
        std::sync::Arc::new(|_unit: String| {
            Box::pin(async { anyhow::Ok(()) }) as std::pin::Pin<
                Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send>,
            >
        })
    }

    /// A persisting node plus a LIVE update loop (ticks an hour apart, no
    /// legacy probes, no real restarts) behind `router(state)`; the caller
    /// aborts the loop and removes the dir (the loop holds no files open).
    async fn node_with_live_loop(
        name: &str,
    ) -> (Arc<NodeState>, PathBuf, String, tokio::task::JoinHandle<()>) {
        let (state, dir) = update_api_node(name);
        let opts = crate::release::UpdateLoopOptions {
            tick_secs: 3600,
            jitter_max_secs: 0,
            peers: std::sync::Arc::new(|| Vec::<crate::release::PeerRelstat>::new()),
            restart_env: crate::release::RestartEnv::default(),
            restart: noop_restart_runner(),
            legacy_probe: false,
        };
        let handle = crate::release::spawn_update_loop(state.clone(), opts);
        let addr = serve_update_api(&state).await;
        (state, dir, addr, handle)
    }

    /// Both command routes are behind `auth_middleware`: a request without
    /// the node's headers is never served.
    #[tokio::test]
    async fn release_command_routes_require_auth() {
        let (state, dir) = update_api_node("cmd-auth");
        let addr = serve_update_api(&state).await;
        let plain = reqwest::Client::new();
        for route in ["/api/release/apply", "/api/release/unblock"] {
            let r = plain
                .post(format!("http://{addr}{route}"))
                .json(&serde_json::json!({ "version": "0.3.0" }))
                .send()
                .await
                .unwrap();
            assert!(!r.status().is_success(), "{route} served without auth");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A missing / non-string / non-semver `version`, a body without the
    /// key and a non-object body are all `400` on both routes.
    #[tokio::test]
    async fn release_command_routes_reject_bad_body() {
        let (state, dir) = update_api_node("cmd-badbody");
        let addr = serve_update_api(&state).await;
        let client = NodeClient::new("test-secret".into(), 1);
        for route in ["/api/release/apply", "/api/release/unblock"] {
            for body in [
                serde_json::json!({}),
                serde_json::json!({ "version": "x" }),
                serde_json::json!({ "version": 3 }),
                serde_json::json!([1]),
            ] {
                let r = post_authorized(&client, &addr, route, &body).await;
                assert_eq!(r.status(), reqwest::StatusCode::BAD_REQUEST, "{route} {body}");
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// No update loop was ever started on this node: both routes answer
    /// `503` at once, and the client surfaces the status in its error.
    #[tokio::test]
    async fn release_command_routes_without_loop_answer_503() {
        let (state, dir) = update_api_node("cmd-noloop");
        let addr = serve_update_api(&state).await;
        let client = NodeClient::new("test-secret".into(), 1);
        let v = semver::Version::parse("0.3.0").unwrap();
        let e = client.release_apply(&addr, v.clone()).await.unwrap_err();
        assert!(format!("{e:#}").contains("503"), "apply: {e:#}");
        let e = client.release_unblock(&addr, v).await.unwrap_err();
        assert!(format!("{e:#}").contains("503"), "unblock: {e:#}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// `unblock` reaches the live loop: `200`, the `CommandOutcome` as JSON
    /// (every field on the wire), the version is not in the deny-list.
    #[tokio::test]
    async fn release_unblock_route_reaches_the_live_loop() {
        let (_state, dir, addr, loop_handle) = node_with_live_loop("cmd-unblock").await;
        let client = NodeClient::new("test-secret".into(), 1);
        let v = semver::Version::parse("0.3.0").unwrap();
        let out = client.release_unblock(&addr, v.clone()).await.unwrap();
        assert!(!out.blocked.contains(&v), "{out:?}");
        assert_eq!(out.state, crate::release::ReleaseState::Idle);
        let r = post_authorized(&client, &addr, "/api/release/unblock", &serde_json::json!({ "version": "0.3.0" }))
            .await;
        assert_eq!(r.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = r.json().await.unwrap();
        for key in ["state", "target", "reason", "blocked", "restart_cmd"] {
            assert!(body.get(key).is_some(), "no `{key}` in {body}");
        }
        loop_handle.abort();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// `apply` on a node with nothing staged: the loop refuses, the route
    /// answers `409` with `{"error": …}`, the client carries the reason.
    #[tokio::test]
    async fn release_apply_route_refuses_when_nothing_is_staged() {
        let (_state, dir, addr, loop_handle) = node_with_live_loop("cmd-apply").await;
        let client = NodeClient::new("test-secret".into(), 1);
        let e = client
            .release_apply(&addr, semver::Version::parse("0.3.0").unwrap())
            .await
            .unwrap_err();
        let text = format!("{e:#}");
        assert!(text.contains("409"), "{text}");
        assert!(text.len() > "release apply: демон ответил HTTP 409 Conflict: ".len(), "{text}");
        let r = post_authorized(&client, &addr, "/api/release/apply", &serde_json::json!({ "version": "0.3.0" }))
            .await;
        assert_eq!(r.status(), reqwest::StatusCode::CONFLICT);
        let body: serde_json::Value = r.json().await.unwrap();
        assert!(body.get("error").and_then(|e| e.as_str()).is_some_and(|s| !s.is_empty()), "{body}");
        loop_handle.abort();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The client halves of `release mode` / `release pin` (the routes are
    /// stage 7a): the saved config comes back with the new value.
    #[tokio::test]
    async fn node_client_release_mode_and_pin_talk_to_the_daemon() {
        let (state, dir) = update_api_node("cmd-modepin");
        let addr = serve_update_api(&state).await;
        let client = NodeClient::new("test-secret".into(), 1);
        let v = semver::Version::parse("0.3.0").unwrap();
        let cfg = client
            .release_mode(&addr, crate::release::UpdateMode::Manual)
            .await
            .unwrap();
        assert_eq!(cfg.mode, crate::release::UpdateMode::Manual);
        let cfg = client.release_pin(&addr, Some(v.clone())).await.unwrap();
        assert_eq!(cfg.pin, Some(v));
        assert_eq!(cfg.mode, crate::release::UpdateMode::Manual, "pin keeps the mode");
        let cfg = client.release_pin(&addr, None).await.unwrap();
        assert_eq!(cfg.pin, None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // ---------- stage 10a-2: POST /api/release/announce ----------

    /// A seed node exactly as `echoeye release publish` leaves it: the test
    /// release key is "baked" and `version` is on disk under
    /// `releases/<version>/echoeye` for THIS machine's target.
    async fn seeded_node(
        name: &str,
        version: &str,
    ) -> (
        Arc<NodeState>,
        PathBuf,
        ed25519_dalek::SigningKey,
        crate::release::PublishedRelease,
    ) {
        let (state, dir) = update_api_node(name);
        let key = release_key();
        state.set_release_pubkey(Some(key.verifying_key()));
        let artifact = dir.join("artifact");
        std::fs::write(&artifact, b"fake echoeye binary, not empty").unwrap();
        let published = crate::release::publish_local(
            &dir,
            &artifact,
            version,
            &key,
            &crate::release::current_target(),
            "0.3.0",
        )
        .unwrap();
        (state, dir, key, published)
    }

    /// The body `echoeye release publish` posts: the signed envelope, the
    /// payload as the one canonical string it was signed as.
    fn announce_body(ann: &crate::release::ReleaseAnnounce) -> serde_json::Value {
        json!({ "payload": ann.payload, "sig": ann.sig })
    }

    #[tokio::test]
    async fn announce_route_refuses_a_body_that_is_not_an_envelope_and_a_build_without_key() {
        let (state, dir) = update_api_node("ann-shape");
        let addr = serve_update_api(&state).await;
        let client = NodeClient::new("test-secret".into(), 1);

        // Not an envelope: no sig; payload as an embedded object.
        let r = post_authorized(&client, &addr, "/api/release/announce", &json!({ "payload": "{}" }))
            .await;
        assert_eq!(r.status(), 400);
        let r = post_authorized(
            &client,
            &addr,
            "/api/release/announce",
            &json!({ "payload": { "version": "0.3.0" }, "sig": "00" }),
        )
        .await;
        assert_eq!(r.status(), 400);

        // No token: the middleware guards the route like every /api one.
        let r = reqwest::Client::new()
            .post(format!("http://{addr}/api/release/announce"))
            .json(&json!({ "payload": "{}", "sig": "00" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401);

        // A dev build carries no release key: nothing can be verified, so
        // even a well-formed envelope is refused before any parsing.
        let ann = release_announce(&release_key(), "0.3.0");
        let r = post_authorized(&client, &addr, "/api/release/announce", &announce_body(&ann)).await;
        assert_eq!(r.status(), 503);
        assert!(state.snapshot_msg().release.is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn announce_route_checks_the_signature_then_the_seeded_file() {
        let (state, dir, key, published) = seeded_node("ann-guard", "0.3.0").await;
        let addr = serve_update_api(&state).await;
        let client = NodeClient::new("test-secret".into(), 1);

        // Right key, one hex nibble of the signature flipped.
        let mut tampered = published.announce.clone();
        let flip = if tampered.sig.starts_with('0') { '1' } else { '0' };
        tampered.sig = format!("{flip}{}", &tampered.sig[1..]);
        let r = post_authorized(&client, &addr, "/api/release/announce", &announce_body(&tampered)).await;
        assert_eq!(r.status(), 401, "a damaged signature is refused before any file is looked at");

        // Another publisher's key: 401 as well.
        let foreign = release_announce(&release_key(), "0.3.0");
        let r = post_authorized(&client, &addr, "/api/release/announce", &announce_body(&foreign)).await;
        assert_eq!(r.status(), 401);

        // Right key, valid signature — but nothing is seeded for 0.3.1.
        let unseeded = release_announce(&key, "0.3.1");
        let r = post_authorized(&client, &addr, "/api/release/announce", &announce_body(&unseeded)).await;
        assert_eq!(r.status(), 409);
        let body: serde_json::Value = r.json().await.unwrap();
        assert!(body["error"].as_str().unwrap().contains("seeded file"), "{body}");

        // The file was seeded, then damaged on disk.
        std::fs::write(&published.file, b"damaged after publish").unwrap();
        let r = post_authorized(&client, &addr, "/api/release/announce", &announce_body(&published.announce)).await;
        assert_eq!(r.status(), 409);
        assert!(state.snapshot_msg().release.is_none(), "a refused announce never becomes the node's release");
        assert!(!dir.join(crate::release::RELEASE_CACHE_FILENAME).exists(), "and is never cached");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn announce_route_accepts_caches_and_answers_same_on_a_repeat() {
        let (state, dir, key, published) = seeded_node("ann-accept", "0.3.0").await;
        let addr = serve_update_api(&state).await;
        let client = NodeClient::new("test-secret".into(), 1);

        // The client method `echoeye release publish` uses.
        let reply = client
            .release_announce(&addr, &published.announce.payload, &published.announce.sig)
            .await
            .unwrap();
        assert_eq!(
            reply,
            AnnounceReply { ok: true, version: "0.3.0".into(), same: false }
        );
        assert_eq!(
            state.snapshot_msg().release.as_ref(),
            Some(&published.announce),
            "the next gossip round spreads it"
        );
        assert_eq!(
            crate::release::load_release_cache(&dir, Some(&key.verifying_key())).as_ref(),
            Some(&published.announce),
            "cached like a gossip-delivered announce"
        );

        // The same envelope again: accepted, nothing changes.
        let reply = client
            .release_announce(&addr, &published.announce.payload, &published.announce.sig)
            .await
            .unwrap();
        assert_eq!(reply, AnnounceReply { ok: true, version: "0.3.0".into(), same: true });

        // A second release goes forward, and then the old one is not forward.
        let artifact = dir.join("artifact");
        let next = crate::release::publish_local(
            &dir,
            &artifact,
            "0.3.1",
            &key,
            &crate::release::current_target(),
            "0.3.0",
        )
        .unwrap();
        let reply = client
            .release_announce(&addr, &next.announce.payload, &next.announce.sig)
            .await
            .unwrap();
        assert_eq!(reply, AnnounceReply { ok: true, version: "0.3.1".into(), same: false });
        let e = client
            .release_announce(&addr, &published.announce.payload, &published.announce.sig)
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("already holds release 0.3.1"), "{e:#}");

        // Same version, another payload under the same key: a conflict too.
        let mut resign = next.manifest.clone();
        resign.released_at = "2026-11-29T00:00:00Z".into();
        let other_payload = crate::release::sign_manifest(&resign, &key).unwrap();
        let e = client
            .release_announce(&addr, &other_payload.payload, &other_payload.sig)
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("another payload"), "{e:#}");
        assert_eq!(state.snapshot_msg().release.as_ref(), Some(&next.announce));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
