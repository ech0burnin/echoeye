//! Network-wide configuration, replicated to every node.
//! TOML with strict deserialization: unknown fields are an error,
//! so a stale binary never silently ignores fields written by a newer one.
//!
//! M2.4: `content_hash` covers admin-level content only (revision + nodes +
//! edges WITHOUT latencies). Latencies are runtime measurements: they must not
//! trigger admin conflicts or bump revisions when they churn.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;

pub const DEFAULT_LISTEN_PORT: u16 = 8687;
pub const DEFAULT_GOSSIP_INTERVAL_SECS: u64 = 15;
/// M3.2: default cadence of the directed SSH matrix probes (seconds).
pub const DEFAULT_SSH_CHECK_INTERVAL_SECS: u64 = 60;
/// M3.5: default cadence of the local docker container poll (seconds).
pub const DEFAULT_DOCKER_CHECK_INTERVAL_SECS: u64 = 60;
/// M3.7: how many consecutive failed observations confirm a target down
/// in the event recorder (flap protection). The recorder clamps to >= 1
/// (0 in the config means "down on the first miss", there is no "off").
pub const DEFAULT_FLAP_FAIL_THRESHOLD: u32 = 3;
/// M6: default bind address of the web UI listener (loopback).
pub const DEFAULT_WEBUI_LISTEN: &str = "127.0.0.1:8686";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    /// Monotonic config revision, bumped on every admin change.
    pub revision: u64,
    /// Canonical admin hash; nodes refuse configs whose hash mismatches.
    #[serde(rename = "content-hash")]
    pub content_hash: String,
    /// This node's numeric id within the mesh.
    pub self_id: u32,
    /// Human-readable name shown in the web UI.
    pub self_name: String,
    pub net: NetSection,
    pub auth: AuthSection,
    #[serde(default)]
    pub nodes: Vec<NodeEntry>,
    #[serde(default)]
    pub edges: Vec<EdgeEntry>,
    /// Scheduled HTTP checks ([[checks]] table). Optional, default none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<crate::checks::HttpCheckSpec>,
    /// M3.6: systemd unit names monitored via `systemctl is-active`.
    /// Runtime-observability data (same class as edge `latency_ms`):
    /// NOT part of the admin hash, never bumps revisions when edited.
    /// Empty (default) = the feature is off, bit-for-bit legacy configs.
    ///
    /// NOTE: deliberately a flat key, not `[checks] units`: `checks` is an
    /// array-of-tables (`[[checks]]`) since M3.1, and TOML forbids using
    /// the same key as both a table and an array of tables.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub units: Vec<String>,
    /// M4.1: per-node ntfy push channel for confirmed events. Optional
    /// (absent = feature off, bit-for-bit legacy configs), local-only
    /// like the `net`/`auth` knobs: NOT replicated by gossip and NOT
    /// part of the admin hash — each node pushes (or not) on its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ntfy: Option<crate::ntfy::NtfySection>,
    /// M6: web UI listener tuning (`[webui]`). Absent = defaults
    /// (loopback, see [`WebUiSection`]). Local-node tuning exactly like
    /// `[ntfy]`: gossip merges never touch it and it is NOT part of the
    /// admin hash — each node binds its own web UI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webui: Option<WebUiSection>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetSection {
    #[serde(default = "default_listen_port")]
    pub listen_port: u16,
    #[serde(default = "default_gossip_interval")]
    pub gossip_interval_secs: u64,
    /// M3.2: cadence of the directed SSH matrix probes, seconds.
    /// 0 disables the matrix entirely. NEVER part of the admin hash —
    /// the whole `net` section is local-node runtime tuning (like
    /// listen_port), not replicated admin content.
    #[serde(default = "default_ssh_check_interval")]
    pub ssh_check_interval_secs: u64,
    /// M3.5: cadence of the local docker container poll over
    /// /var/run/docker.sock, seconds. 0 disables the loop entirely.
    /// Same rule as the ssh interval: local-node runtime tuning,
    /// NEVER part of the admin hash.
    #[serde(default = "default_docker_check_interval")]
    pub docker_check_interval_secs: u64,
    /// M3.7: consecutive failed observations needed to confirm a target
    /// down in the event recorder (sites, ssh pairs, peer liveness,
    /// units). Default 3; values are clamped to >= 1 by the recorder
    /// itself, so 0 = "down on the first miss". Same rule as the other
    /// `net` knobs: local-node runtime tuning, NEVER part of the admin hash.
    #[serde(default = "default_flap_fail_threshold")]
    pub flap_fail_threshold: u32,
    /// M6-e: interface the mesh + web UI listener binds to. Default
    /// `0.0.0.0` = every interface (the behavior of every binary before
    /// this knob; required for any node that others dial). A node that
    /// only DIALS OUT — behind NAT, roaming, e.g. a laptop — sets
    /// `"127.0.0.1"`: nothing listens on Wi-Fi/ethernet, the dashboard
    /// stays loopback-only, and no firewall rule is needed.
    #[serde(default = "default_listen_host", skip_serializing_if = "is_default_listen_host")]
    pub listen_host: String,
    /// M6-e: node ids that never become `node:<id>` events on THIS node —
    /// no history lines, no pushes. For nodes whose coming and going is
    /// routine (a laptop that sleeps several times a day), so that
    /// sleep/wake cycles do not spam the event log and the phone. The
    /// nodes table still shows their live/dead state; only the event
    /// stream skips them. Local knob like the rest of `[net]`: put the id
    /// on every node that logs or pushes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quiet_nodes: Vec<u32>,
}

fn default_listen_port() -> u16 {
    DEFAULT_LISTEN_PORT
}

fn default_gossip_interval() -> u64 {
    DEFAULT_GOSSIP_INTERVAL_SECS
}

fn default_ssh_check_interval() -> u64 {
    DEFAULT_SSH_CHECK_INTERVAL_SECS
}

fn default_docker_check_interval() -> u64 {
    DEFAULT_DOCKER_CHECK_INTERVAL_SECS
}

fn default_flap_fail_threshold() -> u32 {
    DEFAULT_FLAP_FAIL_THRESHOLD
}

/// M6-e: interface the mesh/UI listener binds. `0.0.0.0` = every
/// interface — the behavior of every echoeye binary before this knob,
/// and what any node that others dial still needs.
fn default_listen_host() -> String {
    "0.0.0.0".to_string()
}

/// The default host is not written back: configs persisted by this
/// binary stay byte-compatible with older ones (a rollback never trips
/// over `deny_unknown_fields`).
fn is_default_listen_host(host: &str) -> bool {
    host == "0.0.0.0"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthSection {
    /// Shared network secret for HMAC-based periodic tokens.
    pub network_secret: String,
}

/// M6: web UI (`webui.rs`) listener knobs, `[webui]` section. Strict
/// like every other section (unknown fields are an error). Absent
/// section = defaults; the web UI is ALWAYS on (loopback by default) —
/// an explicit section is only needed to rebind (e.g. `0.0.0.0:8686`
/// for LAN access, an operator's conscious choice).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebUiSection {
    /// Bind address, `host:port`.
    #[serde(default = "default_webui_listen")]
    pub listen: String,
}

fn default_webui_listen() -> String {
    DEFAULT_WEBUI_LISTEN.to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeEntry {
    pub id: u32,
    pub name: String,
    /// Hex-encoded ed25519 public key (absent until the node registers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// Reachable address (host:port), absent for nodes behind NAT.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// M2.6: how to reach this node's system sshd for the fallback tunnel.
    /// Absent = no tunnel (current behavior, bit-for-bit).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh: Option<SshDial>,
}

/// SSH dial parameters for the M2.6 fallback tunnel (peer's system sshd,
/// authenticated with our node key). The tunnel always targets the peer's
/// own loopback HTTP port, so no http port is needed here.
///
/// M2.8 jump: `forward_host`/`forward_port` optionally retarget the
/// sshd-side `direct-tcpip` channel at a THIRD host — e.g. reach a peer
/// that is direct-unreachable from us by forwarding through a reachable
/// jumper's sshd. Both absent = M2.6 behavior bit-for-bit (the sshd's own
/// `127.0.0.1:<net.listen_port>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshDial {
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    #[serde(default = "default_ssh_user")]
    pub user: String,
    /// M2.8 jump: host the jumper's sshd connects to on our behalf
    /// (`direct-tcpip` target). Resolved BY the jumper, not by us — may be
    /// a name only the jumper can resolve. None = the jumper's own
    /// loopback (M2.6 behavior).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_host: Option<String>,
    /// M2.8 jump: port on the forward target. None = the peer's
    /// network-global `net.listen_port` (M2.6 behavior).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_port: Option<u16>,
}

fn default_ssh_port() -> u16 {
    crate::tunnel::DEFAULT_SSH_PORT
}

fn default_ssh_user() -> String {
    crate::tunnel::DEFAULT_SSH_USER.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeEntry {
    pub a: u32,
    pub b: u32,
    /// Measured RTT; runtime data, excluded from the admin hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
}

/// Canonical admin-level hash over (revision, nodes, edges-without-latency).
/// Order-independent: nodes sorted by id, edges sorted and normalized,
/// so two configs describing the same network hash identically.
/// M2.6: the node's `ssh` dial info is admin-level addressing metadata
/// (same class as `address`) and IS hashed.
/// Canonical per-node tuple for hashing: (id, name, public_key, address, ssh-dial).
type NodeCanon<'a> = (u32, &'a str, Option<&'a str>, Option<&'a str>, Option<String>);

/// Render `SshDial` into the hash input string. M2.8: the forward fields
/// extend the rendering ONLY when set, so every pre-M2.8 config (no forward
/// fields) keeps the IDENTICAL admin hash — no fleet-wide hash shift. The
/// extended 5-part form cannot collide with the 3-part form because hosts
/// and users never contain ':' (same assumption the 3-part form already
/// makes), and it always carries >= 4 colons.
fn ssh_dial_hash_string(s: &SshDial) -> String {
    match (&s.forward_host, s.forward_port) {
        (None, None) => format!("{}:{}:{}", s.host, s.port, s.user),
        (fh, fp) => format!(
            "{}:{}:{}:{}:{}",
            s.host,
            s.port,
            s.user,
            fh.as_deref().unwrap_or(""),
            fp.map(|p| p.to_string()).unwrap_or_default()
        ),
    }
}

pub fn admin_hash(revision: u64, nodes: &[NodeEntry], edges: &[EdgeEntry]) -> String {
    let mut nodes_canon: Vec<NodeCanon> = nodes
        .iter()
        .map(|n| {
            (
                n.id,
                n.name.as_str(),
                n.public_key.as_deref(),
                n.address.as_deref(),
                n.ssh.as_ref().map(ssh_dial_hash_string),
            )
        })
        .collect();
    nodes_canon.sort_by(|x, y| x.0.cmp(&y.0).then(x.1.cmp(y.1)));
    let mut edges_canon: Vec<(u32, u32)> = edges
        .iter()
        .map(|e| (e.a.min(e.b), e.a.max(e.b)))
        .collect();
    edges_canon.sort();
    let canonical =
        serde_json::to_string(&(revision, nodes_canon, edges_canon)).unwrap_or_default();
    let digest = Sha256::digest(canonical.as_bytes());
    hex::encode(&digest[..12])
}

impl NetworkConfig {
    /// Fresh config for the very first node of a new network.
    pub fn bootstrap(network_secret: String, self_name: String) -> Self {
        let mut cfg = Self {
            revision: 1,
            content_hash: String::new(),
            self_id: 1,
            self_name: self_name.clone(),
            net: NetSection {
                listen_port: DEFAULT_LISTEN_PORT,
                gossip_interval_secs: DEFAULT_GOSSIP_INTERVAL_SECS,
                ssh_check_interval_secs: DEFAULT_SSH_CHECK_INTERVAL_SECS,
                docker_check_interval_secs: DEFAULT_DOCKER_CHECK_INTERVAL_SECS,
                flap_fail_threshold: DEFAULT_FLAP_FAIL_THRESHOLD,
                listen_host: default_listen_host(),
                quiet_nodes: Vec::new(),
            },
            auth: AuthSection { network_secret },
            nodes: vec![NodeEntry {
                id: 1,
                name: self_name.clone(),
                public_key: None,
                address: None,
                ssh: None,
            }],
            edges: Vec::new(),
            checks: Vec::new(),
            units: Vec::new(),
            // M4.1: init deliberately does NOT create an [ntfy] section —
            // the push channel is opt-in, the operator adds it by hand.
            ntfy: None,
            // M6: same for [webui] — absent section means "defaults"
            // (loopback 127.0.0.1:8686), nothing to write into the file.
            webui: None,
        };
        cfg.recompute_hash();
        cfg
    }

    /// Recompute the canonical admin hash from current content.
    pub fn recompute_hash(&mut self) {
        self.content_hash = admin_hash(self.revision, &self.nodes, &self.edges);
    }

    /// M6: effective web UI listen address (`host:port`) — explicit
    /// `[webui] listen` or the loopback default when the section is
    /// absent.
    pub fn webui_listen(&self) -> &str {
        self.webui
            .as_ref()
            .map(|w| w.listen.as_str())
            .unwrap_or(DEFAULT_WEBUI_LISTEN)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read config {}", path.display()))?;
        let cfg: NetworkConfig = toml::from_str(&raw)
            .with_context(|| format!("invalid config {}", path.display()))?;
        Ok(cfg)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let raw = toml::to_string_pretty(self)?;
        std::fs::write(path, raw)
            .with_context(|| format!("cannot write config {}", path.display()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_save_load_roundtrip() {
        let dir = std::env::temp_dir().join("em-config-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("network.toml");
        let cfg = NetworkConfig::bootstrap("secret-тест".into(), "node-1".into());
        cfg.save(&path).unwrap();
        let loaded = NetworkConfig::load(&path).unwrap();
        assert_eq!(cfg.revision, loaded.revision);
        assert_eq!(cfg.content_hash, loaded.content_hash);
        assert_eq!(cfg.nodes.len(), loaded.nodes.len());
        assert_eq!(cfg.self_name, loaded.self_name);
    }

    // ---------- M6: [webui] section ----------

    #[test]
    fn webui_section_defaults_parse_and_reject_unknown() {
        // absent section = None, effective listen = loopback default
        let cfg = NetworkConfig::bootstrap("s".into(), "n1".into());
        assert!(cfg.webui.is_none(), "bootstrap must not write [webui]");
        assert_eq!(cfg.webui_listen(), DEFAULT_WEBUI_LISTEN);

        // explicit rebind roundtrips through TOML
        let mut cfg = NetworkConfig::bootstrap("s".into(), "n1".into());
        cfg.webui = Some(WebUiSection { listen: "0.0.0.0:9000".into() });
        let dir = std::env::temp_dir().join("em-m6-config");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("network.toml");
        cfg.save(&path).unwrap();
        let loaded = NetworkConfig::load(&path).unwrap();
        assert_eq!(loaded.webui_listen(), "0.0.0.0:9000");

        // [webui] parses from raw TOML; unknown fields are rejected (strict)
        let base = "revision = 1\ncontent-hash = \"x\"\nself_id = 1\nself_name = \"n\"\n[net]\nlisten_port = 8687\n[auth]\nnetwork_secret = \"s\"\n";
        let parsed: NetworkConfig =
            toml::from_str(&format!("{base}\n[webui]\nlisten = \"127.0.0.1:9999\"\n")).unwrap();
        assert_eq!(parsed.webui_listen(), "127.0.0.1:9999");
        assert!(toml::from_str::<NetworkConfig>(&format!("{base}\n[webui]\nport = 1\n")).is_err());
    }

    #[test]
    fn unknown_field_is_rejected() {
        let raw = r#"
revision = 1
content-hash = "abc"
self_id = 1
self_name = "n1"
[auth]
network_secret = "s"
bogus_field = 1
"#;
        assert!(toml::from_str::<NetworkConfig>(raw).is_err());
    }

    #[test]
    fn hash_changes_with_content() {
        let mut a = NetworkConfig::bootstrap("s".into(), "n".into());
        let h1 = a.content_hash.clone();
        a.revision += 1;
        a.recompute_hash();
        assert_ne!(h1, a.content_hash);
    }

    #[test]
    fn latency_is_not_part_of_admin_hash() {
        let mut a = NetworkConfig::bootstrap("s".into(), "n".into());
        let mut b = a.clone();
        a.edges.push(EdgeEntry { a: 1, b: 2, latency_ms: None });
        b.edges.push(EdgeEntry { a: 2, b: 1, latency_ms: Some(999) });
        a.recompute_hash();
        b.recompute_hash();
        assert_eq!(
            a.content_hash, b.content_hash,
            "latency and edge direction must not affect the admin hash"
        );
    }

    #[test]
    fn hash_is_order_independent() {
        let mut a = NetworkConfig::bootstrap("s".into(), "n".into());
        let mut b = a.clone();
        a.nodes.push(NodeEntry { id: 2, name: "x".into(), public_key: None, address: None, ssh: None });
        a.nodes.push(NodeEntry { id: 3, name: "y".into(), public_key: None, address: None, ssh: None });
        // same nodes, pushed in reverse order
        b.nodes.push(NodeEntry { id: 3, name: "y".into(), public_key: None, address: None, ssh: None });
        b.nodes.push(NodeEntry { id: 2, name: "x".into(), public_key: None, address: None, ssh: None });
        a.recompute_hash();
        b.recompute_hash();
        assert_eq!(a.content_hash, b.content_hash);
    }

    // ---------- M2.6: ssh dial surface ----------

    #[test]
    fn ssh_dial_roundtrip_with_defaults() {
        let mut cfg = NetworkConfig::bootstrap("s".into(), "n1".into());
        cfg.nodes.push(NodeEntry {
            id: 2,
            name: "nat-child".into(),
            public_key: None,
            address: None,
            ssh: Some(SshDial { host: "203.0.113.5".into(), port: 22, user: "root".into(), forward_host: None, forward_port: None }),
        });
        let dir = std::env::temp_dir().join("em-m26-config");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("network.toml");
        cfg.save(&path).unwrap();
        let loaded = NetworkConfig::load(&path).unwrap();
        assert_eq!(
            loaded.nodes[1].ssh,
            Some(SshDial { host: "203.0.113.5".into(), port: 22, user: "root".into(), forward_host: None, forward_port: None })
        );
        // defaults apply when port/user are omitted
        let raw = r#"
[[nodes]]
id = 3
name = "defaults"
[nodes.ssh]
host = "10.0.0.9"
"#;
        let parsed: NetworkConfig = toml::from_str(&format!(
            "revision = 1\ncontent-hash = \"x\"\nself_id = 1\nself_name = \"n\"\n[net]\nlisten_port = 8687\n[auth]\nnetwork_secret = \"s\"\n{}",
            raw
        ))
        .unwrap();
        assert_eq!(
            parsed.nodes[0].ssh,
            Some(SshDial { host: "10.0.0.9".into(), port: 22, user: "root".into(), forward_host: None, forward_port: None })
        );
    }

    #[test]
    fn pre_m26_config_loads_unchanged() {
        // a config written by an older binary: no ssh anywhere
        let raw = r#"
revision = 4
content-hash = "abc123"
self_id = 1
self_name = "legacy"
[net]
listen_port = 8687
[auth]
network_secret = "s"
[[nodes]]
id = 1
name = "legacy"
[[nodes]]
id = 2
name = "peer"
address = "10.1.1.2:8687"
[[edges]]
a = 1
b = 2
"#;
        let cfg: NetworkConfig = toml::from_str(raw).unwrap();
        assert!(cfg.nodes.iter().all(|n| n.ssh.is_none()));
    }

    #[test]
    fn ssh_unknown_field_rejected() {
        let raw = r#"
revision = 1
content-hash = "x"
self_id = 1
self_name = "n"
[auth]
network_secret = "s"
[[nodes]]
id = 1
name = "n"
[nodes.ssh]
host = "10.0.0.9"
bogus = true
"#;
        assert!(toml::from_str::<NetworkConfig>(raw).is_err());
    }

    #[test]
    fn admin_hash_is_sensitive_to_ssh() {
        let mut a = NetworkConfig::bootstrap("s".into(), "n".into());
        let mut b = a.clone();
        a.nodes.push(NodeEntry {
            id: 2,
            name: "x".into(),
            public_key: None,
            address: None,
            ssh: None,
        });
        b.nodes.push(NodeEntry {
            id: 2,
            name: "x".into(),
            public_key: None,
            address: None,
            ssh: Some(SshDial { host: "10.0.0.9".into(), port: 22, user: "root".into(), forward_host: None, forward_port: None }),
        });
        a.recompute_hash();
        b.recompute_hash();
        assert_ne!(a.content_hash, b.content_hash);
        // and ssh detail differences matter too
        let mut c = b.clone();
        c.nodes[1].ssh = Some(SshDial { host: "10.0.0.9".into(), port: 2222, user: "op".into(), forward_host: None, forward_port: None });
        c.recompute_hash();
        assert_ne!(b.content_hash, c.content_hash);
    }

    // ---------- M2.8: domain addressing ----------

    #[test]
    fn domain_addresses_roundtrip() {
        // Domains are legal everywhere an address/host is expected: stored
        // verbatim, hashed verbatim, resolved at dial time (never here).
        let raw = r#"
revision = 4
content-hash = "abc"
self_id = 1
self_name = "a"
[net]
listen_port = 8687
[auth]
network_secret = "s"
[[nodes]]
id = 2
name = "vps6"
address = "docs.example.internal:8687"
[nodes.ssh]
host = "docs.example.internal"
[[nodes]]
id = 3
name = "vps2"
ssh = { host = "vps2.example.org", port = 22, user = "deploy" }
"#;
        let mut cfg: NetworkConfig = toml::from_str(raw).unwrap();
        assert_eq!(cfg.nodes[0].address.as_deref(), Some("docs.example.internal:8687"));
        assert_eq!(cfg.nodes[0].ssh.as_ref().unwrap().host, "docs.example.internal");
        assert_eq!(cfg.nodes[0].ssh.as_ref().unwrap().port, crate::tunnel::DEFAULT_SSH_PORT);
        let spec = crate::tunnel::TunnelSpec::from_dial(cfg.nodes[0].ssh.as_ref().unwrap(), 8687);
        assert_eq!(spec.ssh_addr, "docs.example.internal:22");

        // full TOML save/load roundtrip preserves the domain verbatim
        let dir = std::env::temp_dir().join("em-m28-domain");
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("network.toml");
        cfg.save(&p).unwrap();
        let loaded = NetworkConfig::load(&p).unwrap();
        assert_eq!(loaded.nodes, cfg.nodes);
        assert_eq!(loaded.content_hash, cfg.content_hash);

        // swapping domain for IP IS an admin change (hash differs) — while
        // the DNS record behind the domain rotating is not (string unchanged)
        let mut other = cfg.clone();
        other.nodes[0].address = Some("192.0.2.10:8687".into());
        other.recompute_hash();
        cfg.recompute_hash();
        assert_ne!(cfg.content_hash, other.content_hash);
    }

    // ---------- M2.8: ssh forward-jump fields ----------

    #[test]
    fn ssh_dial_forward_fields_serde() {
        // omitted -> None (M2.6 semantics, bit-for-bit)
        let raw = r#"
revision = 1
content-hash = "x"
self_id = 1
self_name = "n"
[net]
listen_port = 8687
[auth]
network_secret = "s"
[[nodes]]
id = 1
name = "n"
[nodes.ssh]
host = "10.0.0.9"
"#;
        let parsed: NetworkConfig = toml::from_str(raw).unwrap();
        let ssh = parsed.nodes[0].ssh.as_ref().unwrap();
        assert_eq!(ssh.forward_host, None);
        assert_eq!(ssh.forward_port, None);

        // set -> roundtrip through save/load
        let mut cfg = parsed.clone();
        cfg.nodes[0].ssh = Some(SshDial {
            host: "docs.example.internal".into(),
            port: 22,
            user: "deploy".into(),
            forward_host: Some("vps2.example.org".into()),
            forward_port: Some(8687),
        });
        cfg.recompute_hash();
        let dir = std::env::temp_dir().join("em-m28-forward");
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("network.toml");
        cfg.save(&p).unwrap();
        let loaded = NetworkConfig::load(&p).unwrap();
        assert_eq!(loaded.nodes[0].ssh, cfg.nodes[0].ssh);
        assert_eq!(loaded.content_hash, cfg.content_hash);

        // None fields are NOT serialized (skip_serializing_if): a
        // legacy-style file stays byte-identical in spirit — no
        // "forward_host" keys appear for unset fields
        let mut legacy = parsed;
        legacy.recompute_hash();
        legacy.save(&p).unwrap();
        assert!(!std::fs::read_to_string(&p).unwrap().contains("forward"));

        // unknown fields (typos like forwardhost) still hard-fail
        let raw_typo = r#"
revision = 1
content-hash = "x"
self_id = 1
self_name = "n"
[net]
listen_port = 8687
[auth]
network_secret = "s"
[[nodes]]
id = 1
name = "n"
[nodes.ssh]
host = "10.0.0.9"
forwardhost = "x"
"#;
        assert!(toml::from_str::<NetworkConfig>(raw_typo).is_err());
    }

    #[test]
    fn admin_hash_unchanged_for_legacy_configs_and_shifted_for_jump() {
        // Golden captured from the PRE-M2.8 binary (ea3f393) for exactly
        // this config: proves adding the forward fields did not shift the
        // hash of any existing (forward-less) config.
        const M26_GOLDEN: &str = "62257f57c1745661234e65fe";
        let raw = r#"
revision = 4
content-hash = "ignored"
self_id = 1
self_name = "node-1"
[net]
listen_port = 8687
[auth]
network_secret = "s"
[[nodes]]
id = 1
name = "node-1"
[[nodes]]
id = 2
name = "nat-child"
[nodes.ssh]
host = "203.0.113.5"
port = 2222
user = "op"
[[nodes]]
id = 3
name = "direct"
address = "docs.example.internal:8687"
[[edges]]
a = 1
b = 2
"#;
        let mut cfg: NetworkConfig = toml::from_str(raw).unwrap();
        cfg.recompute_hash();
        assert_eq!(cfg.content_hash, M26_GOLDEN);

        // loaded + re-saved (roundtrip) keeps the same hash
        let dir = std::env::temp_dir().join("em-m28-golden");
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("network.toml");
        cfg.save(&p).unwrap();
        let mut reloaded = NetworkConfig::load(&p).unwrap();
        reloaded.recompute_hash();
        assert_eq!(reloaded.content_hash, M26_GOLDEN);

        // struct-built entry with explicit forward None -> same tuple
        let mut by_struct = cfg.clone();
        by_struct.nodes[1].ssh = Some(SshDial {
            host: "203.0.113.5".into(),
            port: 2222,
            user: "op".into(),
            forward_host: None,
            forward_port: None,
        });
        by_struct.recompute_hash();
        assert_eq!(by_struct.content_hash, M26_GOLDEN);

        // declaring a jump IS an admin change: every forward variation
        // shifts the hash away from the golden (and from each other)
        let mut jumped = cfg.clone();
        let base = cfg.nodes[1].ssh.clone().unwrap();
        jumped.nodes[1].ssh = Some(SshDial {
            forward_host: Some("vps2.example.org".into()),
            forward_port: Some(8687),
            ..base.clone()
        });
        jumped.recompute_hash();
        assert_ne!(jumped.content_hash, M26_GOLDEN);
        let mut host_only = cfg.clone();
        host_only.nodes[1].ssh = Some(SshDial { forward_host: Some("vps2.example.org".into()), ..base.clone() });
        host_only.recompute_hash();
        let mut port_only = cfg;
        port_only.nodes[1].ssh = Some(SshDial { forward_port: Some(8687), ..base });
        port_only.recompute_hash();
        assert_ne!(host_only.content_hash, M26_GOLDEN);
        assert_ne!(port_only.content_hash, M26_GOLDEN);
        assert_ne!(host_only.content_hash, port_only.content_hash);
    }

    // ---------- M3.6: systemd units ----------

    #[test]
    fn units_default_empty_and_roundtrip() {
        // A legacy config (no units key) parses to an empty list: feature off.
        let raw = r#"
revision = 1
content-hash = "x"
self_id = 1
self_name = "n"
[net]
listen_port = 8687
[auth]
network_secret = "s"
"#;
        let cfg: NetworkConfig = toml::from_str(raw).unwrap();
        assert!(cfg.units.is_empty());

        // A config with units parses and survives a full save/load roundtrip.
        let raw_units = r#"
revision = 1
content-hash = "x"
self_id = 1
self_name = "n"
units = ["zeroclaw.service", "docker.service"]
[net]
listen_port = 8687
[auth]
network_secret = "s"
"#;
        let cfg: NetworkConfig = toml::from_str(raw_units).unwrap();
        assert_eq!(cfg.units, vec!["zeroclaw.service", "docker.service"]);

        let dir = std::env::temp_dir().join("em-m36-config");
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("network.toml");
        cfg.save(&p).unwrap();
        let loaded = NetworkConfig::load(&p).unwrap();
        assert_eq!(loaded.units, cfg.units);

        // skip_serializing_if: an empty units list writes no key at all —
        // a legacy config re-saved by this binary stays byte-identical
        // where it matters (no stray "units = []" noise).
        let mut legacy = loaded;
        legacy.units = Vec::new();
        legacy.save(&p).unwrap();
        assert!(!std::fs::read_to_string(&p).unwrap().contains("units"));
    }

    #[test]
    fn units_do_not_shift_admin_hash() {
        // Units are runtime observability config (same class as edge
        // latencies): editing them must NOT change the admin hash.
        let mut a = NetworkConfig::bootstrap("s".into(), "n".into());
        let mut b = a.clone();
        b.units = vec!["zeroclaw.service".into(), "docker.service".into()];
        a.recompute_hash();
        b.recompute_hash();
        assert_eq!(
            a.content_hash, b.content_hash,
            "units must not affect the admin hash"
        );
    }

    // ---------- M4.1: ntfy section ----------

    #[test]
    fn ntfy_section_absent_by_default_and_roundtrip() {
        // Legacy config (no [ntfy]): feature off, parses cleanly.
        let raw = r#"
revision = 1
content-hash = "x"
self_id = 1
self_name = "n"
[net]
listen_port = 8687
[auth]
network_secret = "s"
"#;
        let cfg: NetworkConfig = toml::from_str(raw).unwrap();
        assert!(cfg.ntfy.is_none());

        // Minimal section: priorities fall back to the 4/3 defaults.
        let raw_min = r#"
revision = 1
content-hash = "x"
self_id = 1
self_name = "n"
[net]
listen_port = 8687
[auth]
network_secret = "s"
[ntfy]
url = "http://127.0.0.1:8888"
topic = "test-topic"
"#;
        let cfg: NetworkConfig = toml::from_str(raw_min).unwrap();
        let n = cfg.ntfy.as_ref().unwrap();
        assert_eq!(n.priority_down, 4);
        assert_eq!(n.priority_recovered, 3);

        // Full section survives a save/load roundtrip (test endpoint
        // only — real urls/topics never live in the repo).
        let mut cfg = cfg.clone();
        cfg.ntfy.as_mut().unwrap().priority_down = 5;
        cfg.ntfy.as_mut().unwrap().priority_recovered = 2;
        let dir = std::env::temp_dir().join("em-m41-config");
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("network.toml");
        cfg.save(&p).unwrap();
        let loaded = NetworkConfig::load(&p).unwrap();
        assert_eq!(loaded.ntfy, cfg.ntfy);

        // skip_serializing_if: a config WITHOUT the section re-saves
        // without an [ntfy] table — legacy configs stay byte-clean.
        let mut legacy = loaded;
        legacy.ntfy = None;
        legacy.save(&p).unwrap();
        assert!(!std::fs::read_to_string(&p).unwrap().contains("ntfy"));
    }

    #[test]
    fn ntfy_unknown_field_rejected() {
        // Strict parse (deny_unknown_fields) reaches the section too:
        // a typo'd key must fail the load, not be silently ignored.
        let raw = r#"
revision = 1
content-hash = "x"
self_id = 1
self_name = "n"
[net]
listen_port = 8687
[auth]
network_secret = "s"
[ntfy]
url = "http://127.0.0.1:8888"
topic = "test-topic"
prioity_down = 4
"#;
        assert!(toml::from_str::<NetworkConfig>(raw).is_err());
    }

    #[test]
    fn ntfy_section_does_not_affect_admin_hash() {
        // Push config is local-node tuning (same class as net.*): adding
        // or editing [ntfy] must never shift the admin hash or the
        // mesh would see phantom admin conflicts.
        let mut a = NetworkConfig::bootstrap("s".into(), "n".into());
        let mut b = a.clone();
        b.ntfy = Some(crate::ntfy::NtfySection {
            url: "http://127.0.0.1:8888".into(),
            topic: "test-topic".into(),
            priority_down: 5,
            priority_recovered: 1,
        });
        a.recompute_hash();
        b.recompute_hash();
        assert_eq!(
            a.content_hash, b.content_hash,
            "[ntfy] must not affect the admin hash"
        );
    }

    // ---------- M3.2: ssh matrix interval ----------

    #[test]
    fn ssh_interval_default_and_roundtrip() {
        // A legacy config (no ssh_check_interval_secs key) parses with the
        // default cadence: the feature is on without any config edit.
        let raw = r#"
revision = 1
content-hash = "x"
self_id = 1
self_name = "n"
[net]
listen_port = 8687
[auth]
network_secret = "s"
"#;
        let cfg: NetworkConfig = toml::from_str(raw).unwrap();
        assert_eq!(cfg.net.ssh_check_interval_secs, DEFAULT_SSH_CHECK_INTERVAL_SECS);
        assert_eq!(cfg.net.ssh_check_interval_secs, 60);

        // An explicit value parses and survives a full save/load roundtrip
        // (including 0 = feature off).
        let raw_on = r#"
revision = 1
content-hash = "x"
self_id = 1
self_name = "n"
[net]
listen_port = 8687
ssh_check_interval_secs = 5
[auth]
network_secret = "s"
"#;
        let cfg: NetworkConfig = toml::from_str(raw_on).unwrap();
        assert_eq!(cfg.net.ssh_check_interval_secs, 5);
        let dir = std::env::temp_dir().join("em-m32-config");
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("network.toml");
        cfg.save(&p).unwrap();
        let loaded = NetworkConfig::load(&p).unwrap();
        assert_eq!(loaded.net.ssh_check_interval_secs, 5);

        let mut off = cfg.clone();
        off.net.ssh_check_interval_secs = 0;
        off.save(&p).unwrap();
        assert_eq!(NetworkConfig::load(&p).unwrap().net.ssh_check_interval_secs, 0);
    }

    // ---------- M3.5: docker poll interval ----------

    #[test]
    fn docker_interval_default_and_roundtrip() {
        // A legacy config (no docker_check_interval_secs key) parses with
        // the default cadence: the feature is on without any config edit.
        let raw = r#"
revision = 1
content-hash = "x"
self_id = 1
self_name = "n"
[net]
listen_port = 8687
[auth]
network_secret = "s"
"#;
        let cfg: NetworkConfig = toml::from_str(raw).unwrap();
        assert_eq!(cfg.net.docker_check_interval_secs, DEFAULT_DOCKER_CHECK_INTERVAL_SECS);
        assert_eq!(cfg.net.docker_check_interval_secs, 60);

        // An explicit value parses and survives a full save/load roundtrip
        // (including 0 = feature off).
        let raw_on = r#"
revision = 1
content-hash = "x"
self_id = 1
self_name = "n"
[net]
listen_port = 8687
docker_check_interval_secs = 5
[auth]
network_secret = "s"
"#;
        let cfg: NetworkConfig = toml::from_str(raw_on).unwrap();
        assert_eq!(cfg.net.docker_check_interval_secs, 5);
        let dir = std::env::temp_dir().join("em-m35-config");
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("network.toml");
        cfg.save(&p).unwrap();
        let loaded = NetworkConfig::load(&p).unwrap();
        assert_eq!(loaded.net.docker_check_interval_secs, 5);

        let mut off = cfg.clone();
        off.net.docker_check_interval_secs = 0;
        off.save(&p).unwrap();
        assert_eq!(NetworkConfig::load(&p).unwrap().net.docker_check_interval_secs, 0);
    }

    // ---------- M3.7: flap fail threshold ----------

    #[test]
    fn flap_threshold_default_and_roundtrip() {
        // A legacy config (no flap_fail_threshold key) parses with the
        // default: existing fleets get flap protection with zero edits.
        let raw = r#"
revision = 1
content-hash = "x"
self_id = 1
self_name = "n"
[net]
listen_port = 8687
[auth]
network_secret = "s"
"#;
        let cfg: NetworkConfig = toml::from_str(raw).unwrap();
        assert_eq!(cfg.net.flap_fail_threshold, DEFAULT_FLAP_FAIL_THRESHOLD);
        assert_eq!(cfg.net.flap_fail_threshold, 3);

        // An explicit value parses and survives a full save/load roundtrip.
        let raw_on = r#"
revision = 1
content-hash = "x"
self_id = 1
self_name = "n"
[net]
listen_port = 8687
flap_fail_threshold = 5
[auth]
network_secret = "s"
"#;
        let cfg: NetworkConfig = toml::from_str(raw_on).unwrap();
        assert_eq!(cfg.net.flap_fail_threshold, 5);
        let dir = std::env::temp_dir().join("em-m37-config");
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("network.toml");
        cfg.save(&p).unwrap();
        assert_eq!(NetworkConfig::load(&p).unwrap().net.flap_fail_threshold, 5);

        // 0 roundtrips verbatim: it is a VALUE ("down on first miss",
        // clamped to 1 inside FlapTracker), not an off-switch.
        let mut zero = cfg.clone();
        zero.net.flap_fail_threshold = 0;
        zero.save(&p).unwrap();
        assert_eq!(NetworkConfig::load(&p).unwrap().net.flap_fail_threshold, 0);
    }

    #[test]
    fn net_fields_do_not_affect_admin_hash() {
        // The whole net section is local tuning, never admin content:
        // differing listen ports / gossip, ssh-matrix and docker
        // intervals and the flap threshold must all hash identically
        // (mesh nodes tune cadence and sensitivity independently).
        let mut a = NetworkConfig::bootstrap("s".into(), "n".into());
        let mut b = a.clone();
        let mut c = a.clone();
        b.net.listen_port = 9999;
        b.net.gossip_interval_secs = 30;
        b.net.ssh_check_interval_secs = 5;
        b.net.docker_check_interval_secs = 7;
        b.net.flap_fail_threshold = 5;
        c.net.ssh_check_interval_secs = 0;
        c.net.docker_check_interval_secs = 0;
        c.net.flap_fail_threshold = 1;
        a.recompute_hash();
        b.recompute_hash();
        c.recompute_hash();
        assert_eq!(a.content_hash, b.content_hash, "net fields must not affect the admin hash");
        assert_eq!(a.content_hash, c.content_hash, "monitors off must not affect the admin hash");
    }
}

#[cfg(test)]
mod m6e_tests {
    use super::*;

    /// A pre-knob config (no `listen_host`, no `quiet_nodes`) must load
    /// with the legacy behavior and stay byte-compatible on save; the
    /// knobs themselves round-trip.
    #[test]
    fn net_listen_knobs_default_to_legacy_behavior() {
        let cfg: NetworkConfig = toml::from_str(
            r#"
revision = 1
content-hash = ""
self_id = 1
self_name = "n1"
[net]
listen_port = 8686
[auth]
network_secret = "s"
"#,
        )
        .unwrap();
        assert_eq!(cfg.net.listen_host, "0.0.0.0", "old configs keep binding every interface");
        assert!(cfg.net.quiet_nodes.is_empty());
        let out = toml::to_string(&cfg).unwrap();
        assert!(!out.contains("listen_host"), "the default host is not written back");
        assert!(!out.contains("quiet_nodes"), "an empty ignore list is not written back");

        let cfg2: NetworkConfig = toml::from_str(
            r#"
revision = 1
content-hash = ""
self_id = 5
self_name = "laptop"
[net]
listen_port = 8686
listen_host = "127.0.0.1"
quiet_nodes = [5]
[auth]
network_secret = "s"
"#,
        )
        .unwrap();
        assert_eq!(cfg2.net.listen_host, "127.0.0.1");
        assert_eq!(cfg2.net.quiet_nodes, vec![5]);

        // The admin hash ignores both knobs, like the rest of [net].
        let mut a = NetworkConfig::bootstrap("s".into(), "n".into());
        let mut b = a.clone();
        b.net.listen_host = "127.0.0.1".into();
        b.net.quiet_nodes = vec![5];
        a.recompute_hash();
        b.recompute_hash();
        assert_eq!(a.content_hash, b.content_hash, "listen knobs must not affect the admin hash");
    }
}
