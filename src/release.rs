//! Release manifest and its ed25519 signature — the trust root of binary
//! auto-update (DECISIONS.md §1–2).
//!
//! Wire and disk form is `{"payload": "<json string>", "sig": "<128 hex>"}`.
//! Only the raw `payload` bytes are ever signed — the message is
//! `SIGNING_DOMAIN ++ payload.as_bytes()` — and the verifier checks exactly the
//! bytes it received. Re-serialising a [`ReleaseManifest`] for verification is
//! forbidden by construction: every verify entry point takes `&str`, never a
//! struct (conductor's note 4). Fail-closed throughout: no key, bad hex, bad
//! signature, bad JSON or an unknown `format` all yield `Err`, and the caller
//! must store and install nothing in that case (conductor's note 5).

use anyhow::{anyhow, bail, ensure, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt;

/// Current manifest schema version (the `format` field). An unknown value
/// rejects the manifest (`blocked: unknown format <n>`).
pub const MANIFEST_FORMAT: u32 = 1;

/// Domain-separation prefix: the signed message is `SIGNING_DOMAIN ++ payload`.
/// Keeps release signatures distinct from node identity signatures made with
/// the same primitive (crypto.rs).
pub const SIGNING_DOMAIN: &[u8] = b"echoeye-release-v1\n";

/// Signature encoding: an ed25519 signature is 64 raw bytes = 128 hex chars.
pub const SIG_HEX_LEN: usize = 128;

/// Release public key (64 hex chars) baked in at build time via
/// `ECHOEYE_RELEASE_PUBKEY`. `option_env!` works without a build script; the
/// release-profile check that makes the key mandatory is stage 10. `None`
/// means the binary can never verify a release (`blocked: no release key`).
pub const RELEASE_PUBKEY_HEX: Option<&str> = option_env!("ECHOEYE_RELEASE_PUBKEY");

/// Signed release manifest — the `payload` string once parsed.
///
/// Field order is the canonical key order (`serde_json::to_string`); the
/// publisher serialises it exactly once and signs that string. No
/// `deny_unknown_fields`: readers ignore fields they do not know, and any
/// future field must be `#[serde(default)]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    /// Schema version, [`MANIFEST_FORMAT`] today.
    pub format: u32,
    /// Release version (semver) — merge key and install target.
    pub version: String,
    /// RFC3339 build time, informational only (no LWW by clock).
    pub released_at: String,
    /// First 4 bytes of the signing pubkey as 8 hex chars (rotation hook).
    pub key_id: String,
    /// One entry per target platform.
    pub artifacts: Vec<PlatformArtifact>,
}

/// One platform's binary inside a [`ReleaseManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformArtifact {
    /// rustc target triple; a node picks the entry matching its platform.
    pub target: String,
    /// File name under `releases/<version>/`.
    pub file: String,
    /// Exact size in bytes (the download stream is cut on overflow).
    pub size: u64,
    /// Lowercase hex SHA-256 of the file contents.
    pub sha256: String,
    /// Minimum node version whose updater can install this artifact.
    pub min_runner: String,
}

/// Wire/disk envelope: `release = { "payload": "<json>", "sig": "<128 hex>" }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseAnnounce {
    /// Canonical JSON produced by one `serde_json::to_string` at publish time.
    pub payload: String,
    /// ed25519 over `SIGNING_DOMAIN ++ payload`, 128 hex chars.
    pub sig: String,
}

impl ReleaseManifest {
    /// Canonical payload — `serde_json::to_string` of the manifest, no `sig`
    /// field. Called exactly once by the publisher; readers never call it.
    pub fn to_payload(&self) -> Result<String> {
        serde_json::to_string(self).context("serialise release manifest")
    }
}

/// `key_id` of a pubkey: its first 4 bytes, 8 lowercase hex chars.
pub fn key_id(pubkey: &VerifyingKey) -> String {
    let bytes = pubkey.to_bytes();
    hex::encode(&bytes[..4])
}

/// Parse a baked-in public key: 64 hex chars → 32 bytes → ed25519 point.
/// Surrounding whitespace is tolerated (CI env vars); anything else is `Err`.
pub fn parse_pubkey(hex_key: &str) -> Result<VerifyingKey> {
    let bytes: [u8; 32] = hex::decode(hex_key.trim())
        .context("release pubkey is not hex")?
        .try_into()
        .map_err(|v: Vec<u8>| {
            anyhow!("release pubkey must be 32 bytes (64 hex), got {} bytes", v.len())
        })?;
    VerifyingKey::from_bytes(&bytes).context("release pubkey is not a valid ed25519 point")
}

/// The release pubkey baked in at build time (`ECHOEYE_RELEASE_PUBKEY`).
/// `Ok(None)` = built without a key: every verify fails (`blocked: no release
/// key`). `Err` = a key is present but malformed — fail loudly, never trust.
pub fn release_pubkey() -> Result<Option<VerifyingKey>> {
    match RELEASE_PUBKEY_HEX {
        Some(hex_key) => parse_pubkey(hex_key).map(Some),
        None => Ok(None),
    }
}

/// The signed message: `SIGNING_DOMAIN ++ payload` (raw bytes as received).
fn signed_message(payload: &str) -> Vec<u8> {
    let mut msg = Vec::with_capacity(SIGNING_DOMAIN.len() + payload.len());
    msg.extend_from_slice(SIGNING_DOMAIN);
    msg.extend_from_slice(payload.as_bytes());
    msg
}

/// Sign a payload string exactly as given: ed25519 over
/// `SIGNING_DOMAIN ++ payload`, lowercase hex (128 chars).
pub fn sign_payload(payload: &str, key: &SigningKey) -> String {
    let msg = signed_message(payload);
    hex::encode(key.sign(&msg).to_bytes())
}

/// Publish side: serialise the manifest once, sign the resulting string and
/// return the envelope to store / gossip. The payload promises `key_id`, so it
/// must match the signing key; `format` must be the current schema.
pub fn sign_manifest(manifest: &ReleaseManifest, key: &SigningKey) -> Result<ReleaseAnnounce> {
    ensure!(
        manifest.format == MANIFEST_FORMAT,
        "cannot sign manifest with format {}",
        manifest.format
    );
    let signing_key_id = key_id(&key.verifying_key());
    ensure!(
        manifest.key_id == signing_key_id,
        "manifest key_id {} does not match signing key {}",
        manifest.key_id,
        signing_key_id
    );
    let payload = manifest.to_payload()?;
    let sig = sign_payload(&payload, key);
    Ok(ReleaseAnnounce { payload, sig })
}

/// Signature check only — over the raw `payload` bytes, no re-serialisation.
/// `None` pubkey, bad hex, wrong length or a non-matching signature → `Err`.
pub fn verify_payload(payload: &str, sig: &str, pubkey: Option<&VerifyingKey>) -> Result<()> {
    let Some(pubkey) = pubkey else {
        bail!("no release key");
    };
    let sig_bytes: [u8; 64] = hex::decode(sig)
        .context("release sig is not hex")?
        .try_into()
        .map_err(|v: Vec<u8>| {
            anyhow!("release sig must be 64 bytes (128 hex), got {} bytes", v.len())
        })?;
    let msg = signed_message(payload);
    pubkey
        .verify(&msg, &Signature::from_bytes(&sig_bytes))
        .context("release signature invalid")
}

/// Full verification of a received release: signature over the raw payload,
/// then parse, then schema check. Takes `&str` on purpose — the verifier never
/// re-serialises. Any failure is `Err`; the caller stores and installs nothing.
pub fn verify_manifest(
    payload: &str,
    sig: &str,
    pubkey: Option<&VerifyingKey>,
) -> Result<ReleaseManifest> {
    verify_payload(payload, sig, pubkey)?;
    let manifest: ReleaseManifest =
        serde_json::from_str(payload).context("release payload is not a valid manifest")?;
    ensure!(
        manifest.format == MANIFEST_FORMAT,
        "unknown format {}",
        manifest.format
    );
    Ok(manifest)
}

/// `verify_manifest` against the key baked into this binary.
pub fn verify_with_baked_key(payload: &str, sig: &str) -> Result<ReleaseManifest> {
    let pubkey = release_pubkey()?;
    verify_manifest(payload, sig, pubkey.as_ref())
}

// ---------- gossip merge + release.json cache (stage 3) ----------

/// The baked-in release pubkey as a plain `Option` — what `NodeState` holds
/// for verifying incoming releases. `Ok(Some(k))` → `Some(k)`; `Ok(None)`
/// (built without `ECHOEYE_RELEASE_PUBKEY`: dev and test builds) → `None`;
/// a key that is present but malformed → `None` + `error!` — never panic,
/// never trust. Fail-closed: with `None`, [`merge_release`] rejects all.
pub fn baked_pubkey_or_none() -> Option<VerifyingKey> {
    match release_pubkey() {
        Ok(key) => key,
        Err(e) => {
            tracing::error!(error = %e, "baked release pubkey is malformed, releases disabled");
            None
        }
    }
}

/// Deserialize the gossip `release` field leniently (same shape as
/// `channels::deserialize_channels_gossip`): an absent field is `None`, and a
/// present value that does not decode into a [`ReleaseAnnounce`] — a future
/// wire shape from a newer binary, a bare number, a broken object — becomes
/// `None` too instead of failing the WHOLE topology message. The release
/// simply re-arrives once this node is upgraded. No crypto here: the
/// signature is checked on merge ([`merge_release`]), never while decoding.
pub fn deserialize_release_gossip<'de, D>(d: D) -> Result<Option<ReleaseAnnounce>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Option::<serde_json::Value>::deserialize(d)?;
    match raw {
        None => Ok(None),
        Some(v) => match serde_json::from_value::<ReleaseAnnounce>(v) {
            Ok(ann) => Ok(Some(ann)),
            Err(e) => {
                tracing::debug!(error = %e, "ignoring undecodable release announce");
                Ok(None)
            }
        },
    }
}

/// Deserialize the gossip `relstat` field leniently, exactly as
/// [`deserialize_release_gossip`]: absent → `None`; a value that does not
/// decode into a [`NodeReleaseStatus`] — a future wire shape from a newer
/// binary, a bare string, an object without `running` — becomes `None` too
/// instead of failing the WHOLE topology message. The node then looks legacy
/// until it is upgraded; a plain wrong shape is a debug log, nothing more.
pub fn deserialize_relstat_gossip<'de, D>(d: D) -> Result<Option<NodeReleaseStatus>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Option::<serde_json::Value>::deserialize(d)?;
    match raw {
        None => Ok(None),
        Some(v) => match serde_json::from_value::<NodeReleaseStatus>(v) {
            Ok(rs) => Ok(Some(rs)),
            Err(e) => {
                tracing::debug!(error = %e, "ignoring undecodable relstat");
                Ok(None)
            }
        },
    }
}

/// Outcome of [`merge_release`] — a pure decision; the caller
/// (`NodeState::apply_release`) owns logging and persistence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseMerge {
    /// Fail-closed: no key, bad signature, payload not a manifest, unknown
    /// `format`, or `version` not semver. Store nothing, relay nothing. The
    /// string is the reason (the verify error text) for the debug log.
    Reject(String),
    /// No local release, or incoming version strictly greater: replace local.
    Replace,
    /// Same version, byte-identical payload: no-op.
    Same,
    /// Same version, other payload bytes — a re-signed release under the same
    /// version (forbidden). Keep the local one; the caller warns.
    SameVersionOtherPayload,
    /// Incoming version lower: ignore. No LWW by clock, ever.
    Lower,
}

/// Pure merge decision for an incoming announce against the local one
/// (DECISIONS.md §1: strictly forward by semver). The verifying key is a
/// parameter on purpose — tests pass a test key, production passes the baked
/// key. Verification comes FIRST: a `Reject` never depends on the version
/// comparison, so an untrusted announce is dropped even when it is "lower".
///
/// The local announce is not re-verified (it was verified when accepted via
/// `apply_release` and when loaded via [`load_release_cache`]); only its
/// version is parsed. Should the local payload not parse (impossible through
/// the public API), a VERIFIED incoming beats it → `Replace`.
pub fn merge_release(
    local: Option<&ReleaseAnnounce>,
    incoming: &ReleaseAnnounce,
    pubkey: Option<&VerifyingKey>,
) -> ReleaseMerge {
    let manifest = match verify_manifest(&incoming.payload, &incoming.sig, pubkey) {
        Ok(m) => m,
        Err(e) => return ReleaseMerge::Reject(e.to_string()),
    };
    let incoming_version = match semver::Version::parse(&manifest.version) {
        Ok(v) => v,
        Err(e) => {
            return ReleaseMerge::Reject(format!(
                "release version {:?} is not semver: {e}",
                manifest.version
            ))
        }
    };
    let Some(local) = local else {
        return ReleaseMerge::Replace;
    };
    let Ok(local_version) = payload_semver(&local.payload) else {
        return ReleaseMerge::Replace;
    };
    match incoming_version.cmp(&local_version) {
        Ordering::Greater => ReleaseMerge::Replace,
        Ordering::Less => ReleaseMerge::Lower,
        Ordering::Equal if incoming.payload == local.payload => ReleaseMerge::Same,
        Ordering::Equal => ReleaseMerge::SameVersionOtherPayload,
    }
}

/// `payload` → manifest → its `version` as semver. For an already verified
/// local announce inside [`merge_release`].
fn payload_semver(payload: &str) -> Result<semver::Version> {
    let manifest: ReleaseManifest =
        serde_json::from_str(payload).context("release payload is not a valid manifest")?;
    semver::Version::parse(&manifest.version)
        .with_context(|| format!("release version {:?} is not semver", manifest.version))
}

/// Cache file for the last accepted release, next to network.toml and
/// `channel.json`. Holds the signed envelope `{payload, sig}` — never a parsed
/// manifest — so the signature is re-checked on every load.
pub const RELEASE_CACHE_FILENAME: &str = "release.json";

/// Persist `ann` to `dir/release.json` atomically (tmp + rename, like
/// `channels::save_cache`). Only called for a verified announce that won the
/// merge (`Replace`). The `Err` goes to the caller, which logs a warn — a
/// failed cache write is never fatal: gossip re-delivers the release.
pub fn save_release_cache(dir: &Path, ann: &ReleaseAnnounce) -> Result<()> {
    let path = dir.join(RELEASE_CACHE_FILENAME);
    let tmp = dir.join(format!("{RELEASE_CACHE_FILENAME}.tmp"));
    let json = serde_json::to_string_pretty(ann).context("serialise release cache")?;
    std::fs::write(&tmp, json).with_context(|| format!("write {}", tmp.display()))?;
    std::fs::rename(&tmp, &path).with_context(|| format!("rename to {}", path.display()))?;
    Ok(())
}

/// Load `dir/release.json`. Missing file → `None` (fresh node). A present file
/// is ALWAYS re-verified with `verify_manifest(payload, sig, pubkey)`; any
/// failure — unreadable file, not an envelope, tampered payload, bad
/// signature, unknown `format`, or no key at all (dev build) — is `None` +
/// debug log. Fail-closed: an unverified cache entry never reaches
/// `NodeState::release`. `pubkey` is a parameter so this is testable.
pub fn load_release_cache(dir: &Path, pubkey: Option<&VerifyingKey>) -> Option<ReleaseAnnounce> {
    let path = dir.join(RELEASE_CACHE_FILENAME);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            tracing::debug!(error = %e, path = %path.display(), "release cache unreadable, ignored");
            return None;
        }
    };
    let ann: ReleaseAnnounce = match serde_json::from_str(&text) {
        Ok(a) => a,
        Err(e) => {
            tracing::debug!(
                error = %e,
                path = %path.display(),
                "release cache is not an announce envelope, ignored"
            );
            return None;
        }
    };
    match verify_manifest(&ann.payload, &ann.sig, pubkey) {
        Ok(_) => Some(ann),
        Err(e) => {
            tracing::debug!(error = %e, path = %path.display(), "release cache failed verification, ignored");
            None
        }
    }
}

// ---------- stage 4: release storage, target triple, download receiver ----------

/// Sub-directory of the node dir (the parent of `persist_path`, next to
/// `network.toml`, `channel.json` and `release.json`) holding the binaries:
/// `<dir>/releases/<version>/<file>`.
pub const RELEASES_DIRNAME: &str = "releases";

/// Binary file name when the local manifest does not name one.
pub const RELEASE_BIN_DEFAULT: &str = "echoeye";

/// Suffix of an in-progress download; a finished file carries no suffix.
pub const RELEASE_PART_SUFFIX: &str = ".part";

/// The rustc target triple of THIS binary, `<arch>-unknown-<os>-<env>` —
/// the form [`PlatformArtifact::target`] is written in. Built from the same
/// cfg set the compiler used, so it matches a manifest entry by equality.
pub fn current_target() -> String {
    let arch = if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        std::env::consts::ARCH
    };
    let os = if cfg!(target_os = "linux") { "linux" } else { std::env::consts::OS };
    let triple = format!("{arch}-unknown-{os}");
    if cfg!(target_env = "gnu") {
        format!("{triple}-gnu")
    } else if cfg!(target_env = "musl") {
        format!("{triple}-musl")
    } else {
        triple
    }
}

impl ReleaseManifest {
    /// The artifact built for THIS binary's target ([`current_target`]);
    /// `Err` when the manifest does not ship one for our platform.
    pub fn platform_artifact(&self) -> Result<&PlatformArtifact> {
        let target = current_target();
        self.artifacts
            .iter()
            .find(|a| a.target == target)
            .ok_or_else(|| anyhow!("no artifact for {target}"))
    }
}

/// `<dir>/releases/<version>`. `version` is validated as STRICT semver
/// first — its grammar admits only `[0-9A-Za-z.+-]`, no path separator —
/// so the result can never leave `dir`. Both sides rely on this: the
/// serving handler (400 on `Err`) and the saving client (download refused).
pub fn release_version_dir(dir: &Path, version: &str) -> Result<PathBuf> {
    semver::Version::parse(version).context("bad release version")?;
    Ok(dir.join(RELEASES_DIRNAME).join(version))
}

/// File name of the `version` binary: `artifacts[0].file` of the local
/// manifest when that manifest IS this release (v1 = one artifact per
/// manifest), else [`RELEASE_BIN_DEFAULT`].
pub fn release_file_name(local: Option<&ReleaseManifest>, version: &str) -> String {
    match local {
        Some(m) if m.version == version && !m.artifacts.is_empty() => m.artifacts[0].file.clone(),
        _ => RELEASE_BIN_DEFAULT.to_string(),
    }
}

/// Receives one download into `<file>.part`: every chunk is written AND
/// hashed, the total is capped at the manifest's `size` (one extra byte =
/// error, nothing written), and `finish` checks the exact size and the
/// SHA-256. The file survives ONLY on success — `Drop` removes it on every
/// error path and on a dropped future (task cancellation), so callers never
/// clean up by hand.
pub struct PartWriter {
    file: tokio::fs::File,
    hash: Sha256,
    written: u64,
    expected_size: u64,
    expected_sha256: String,
    path: PathBuf,
    keep: bool,
}

impl PartWriter {
    /// Create (or truncate) `part`, creating parent directories as needed.
    /// `expected_sha256` is stored lower-cased.
    pub async fn create(part: &Path, expected_size: u64, expected_sha256: &str) -> Result<Self> {
        if let Some(parent) = part.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("create {}", parent.display()))?;
        }
        let file = tokio::fs::File::create(part)
            .await
            .with_context(|| format!("create {}", part.display()))?;
        Ok(Self {
            file,
            hash: Sha256::new(),
            written: 0,
            expected_size,
            expected_sha256: expected_sha256.to_ascii_lowercase(),
            path: part.to_path_buf(),
            keep: false,
        })
    }

    /// Write one chunk. A chunk that would push the total past
    /// `expected_size` is an error and is NOT written (the stream is cut).
    pub async fn push(&mut self, chunk: &[u8]) -> Result<()> {
        let new_written = self.written + chunk.len() as u64;
        if new_written > self.expected_size {
            bail!("release stream exceeds manifest size {}", self.expected_size);
        }
        self.file.write_all(chunk).await.context("write release part")?;
        self.hash.update(chunk);
        self.written = new_written;
        Ok(())
    }

    /// Exact size + SHA-256 against the (already signature-verified)
    /// manifest; on success the file is flushed, fsync'd and kept for the
    /// caller to rename into place.
    pub async fn finish(mut self) -> Result<()> {
        if self.written != self.expected_size {
            bail!("short body: got {} of {} bytes", self.written, self.expected_size);
        }
        self.file.flush().await.context("flush release part")?;
        let got = hex::encode(self.hash.clone().finalize());
        if got != self.expected_sha256 {
            bail!("sha256 mismatch: expected {}, got {}", self.expected_sha256, got);
        }
        self.file.sync_all().await.context("sync release part")?;
        self.keep = true;
        Ok(())
    }
}

impl Drop for PartWriter {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// The filesystem holding `dir` must have at least `need` bytes free
/// (the updater asks for 2 × artifact size: the new file + the previous
/// one). `dir` must exist.
pub fn ensure_free_space(dir: &Path, need: u64) -> Result<()> {
    let st = nix::sys::statvfs::statvfs(dir)
        .with_context(|| format!("statvfs {}", dir.display()))?;
    let free = st.blocks_available().saturating_mul(st.fragment_size());
    if free < need {
        bail!(
            "not enough free space on {}: have {} bytes, need {}",
            dir.display(),
            free,
            need
        );
    }
    Ok(())
}

// ---------- stage 5: install — current/previous links, precheck, prune ----------

/// Name of the symlink in `releases/` that points at the directory of the
/// installed release. Its target is RELATIVE — the version directory name,
/// `0.3.0` — so the node directory survives being moved; the launcher
/// resolves it with `readlink -f releases/current` (DECISIONS §5).
pub const RELEASE_CURRENT_LINK: &str = "current";

/// Symlink to the release installed before `current` — the rollback target
/// (`readlink -f releases/previous`, DECISIONS §3 and §5). `switch_current`
/// moves it to the former `current` BEFORE touching `current`.
pub const RELEASE_PREVIOUS_LINK: &str = "previous";

/// Release directories to keep: `current` + `previous` + one spare for a
/// download in flight (DECISIONS §12: at most 3 on disk). `current`,
/// `previous` and anything passed in `extra_protected` are never pruned,
/// even when they alone exceed this number.
pub const RELEASES_KEEP_DEFAULT: usize = 3;

/// The version a `releases/<link>` symlink points at ([`RELEASE_CURRENT_LINK`],
/// [`RELEASE_PREVIOUS_LINK`]). `Ok(None)` when there is no such link; `Err`
/// when the link exists but is unusable — its target is not a version, or the
/// version directory is gone (a dangling link: the launcher would exec
/// nothing, so the caller must hear about it rather than see `None`).
pub fn linked_version(dir: &Path, link: &str) -> Result<Option<semver::Version>> {
    let path = dir.join(RELEASES_DIRNAME).join(link);
    match std::fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(e).with_context(|| format!("stat {}", path.display()));
        }
    }
    let target = std::fs::read_link(&path)
        .with_context(|| format!("readlink {}", path.display()))?;
    let version = target
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| semver::Version::parse(n).ok())
        .ok_or_else(|| {
            anyhow!("release link {link} points to {}, not a version", target.display())
        })?;
    if !release_version_dir(dir, &version.to_string())?.is_dir() {
        bail!("release link {link} is dangling: releases/{version} is missing");
    }
    Ok(Some(version))
}

/// The installed release — the version [`RELEASE_CURRENT_LINK`] points at.
pub fn current_version(dir: &Path) -> Result<Option<semver::Version>> {
    linked_version(dir, RELEASE_CURRENT_LINK)
}

/// The rollback target — the version [`RELEASE_PREVIOUS_LINK`] points at.
pub fn previous_version(dir: &Path) -> Result<Option<semver::Version>> {
    linked_version(dir, RELEASE_PREVIOUS_LINK)
}

/// Every `releases/<semver>/` on disk, newest first. Only directories whose
/// name is strict semver count: the `current`/`previous` links, `.attempt` /
/// `.pending` markers, stray `*.part` files and anything else are skipped
/// silently — they are not releases, and [`prune_releases`] must never
/// touch them. No `releases/` directory → empty.
pub fn release_dirs(dir: &Path) -> Result<Vec<semver::Version>> {
    let releases = dir.join(RELEASES_DIRNAME);
    let entries = match std::fs::read_dir(&releases) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("read {}", releases.display())),
    };
    let mut versions = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| format!("read {}", releases.display()))?;
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if !kind.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if let Ok(version) = semver::Version::parse(name) {
            versions.push(version);
        }
    }
    versions.sort_by(|a, b| b.cmp(a));
    Ok(versions)
}

/// Atomically point `releases/<link>` at `target`: a temporary symlink is
/// created next to it and renamed over the name — `rename(2)` swaps the
/// link in one step, so a reader (the launcher's `readlink -f`) never sees
/// a missing link, only the old or the new target. A leftover temp from a
/// crashed run is removed first.
fn replace_symlink(releases: &Path, link: &str, target: &str) -> Result<()> {
    let tmp = releases.join(format!(".{link}.tmp-{}", std::process::id()));
    let dest = releases.join(link);
    let _ = std::fs::remove_file(&tmp);
    std::os::unix::fs::symlink(target, &tmp)
        .with_context(|| format!("symlink {} -> {target}", tmp.display()))?;
    if let Err(e) = std::fs::rename(&tmp, &dest) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| {
            format!("rename {} over {}", tmp.display(), dest.display())
        });
    }
    Ok(())
}

/// Make `releases/<version>/` the installed release: `previous` first goes
/// to the former `current`, then `current` goes to `version` (DECISIONS §3).
/// The order is the safety property — between the two renames a rollback
/// still finds the release that was running a moment ago under `previous`,
/// and `current` is never absent. Same version again → no-op (`previous` is
/// left alone). A release missing from disk → `Err` before anything is
/// touched; a broken `current` link → its error, likewise untouched.
/// Deliberately unaware of downgrade rules: rollback IS this call with the
/// `previous` version — [`precheck_install`] is where semver is enforced.
pub fn switch_current(dir: &Path, version: &semver::Version) -> Result<()> {
    let vdir = release_version_dir(dir, &version.to_string())?;
    if !vdir.is_dir() {
        bail!("release {version} is not on disk: {}", vdir.display());
    }
    let cur = current_version(dir)?;
    if cur.as_ref() == Some(version) {
        return Ok(());
    }
    let releases = dir.join(RELEASES_DIRNAME);
    if let Some(old) = &cur {
        replace_symlink(&releases, RELEASE_PREVIOUS_LINK, &old.to_string())?;
    }
    replace_symlink(&releases, RELEASE_CURRENT_LINK, &version.to_string())
}

/// A staged release that passed [`precheck_install`]: the verified manifest
/// and the checked binary on disk — all `switch_current` needs to install.
#[derive(Debug, Clone)]
pub struct StagedRelease {
    /// Signature-verified manifest, parsed from the announce's payload.
    pub manifest: ReleaseManifest,
    /// `<dir>/releases/<version>/<file>`: exists, regular, exactly `size`
    /// bytes, SHA-256 as promised, executable.
    pub path: PathBuf,
}

/// The third verify point (DECISIONS §2): the full gate run right before
/// [`switch_current`], over the announce that justified the download and
/// the file it produced. Fail-closed and read-only — writes nothing, ever:
///   1. signature over the raw payload + manifest schema ([`verify_manifest`]);
///   2. no downgrade: the target must be strictly newer than `running`;
///   3. an artifact for THIS platform;
///   4. `running >= min_runner` of that artifact;
///   5. the file is there, regular and exactly `size` bytes;
///   6. its SHA-256 is `sha256` (compared lower-case, streamed in 64 KiB);
///   7. it carries an execute bit (the launcher execs it as is).
pub fn precheck_install(
    dir: &Path,
    running: &semver::Version,
    ann: &ReleaseAnnounce,
    pubkey: Option<&VerifyingKey>,
) -> Result<StagedRelease> {
    use std::io::Read;

    let manifest = verify_manifest(&ann.payload, &ann.sig, pubkey)?;
    let target = semver::Version::parse(&manifest.version).context("bad manifest version")?;
    ensure!(
        target > *running,
        "downgrade refused: running {running}, target {target}"
    );
    let artifact = manifest.platform_artifact()?;
    let min = semver::Version::parse(&artifact.min_runner).context("bad min_runner")?;
    ensure!(
        *running >= min,
        "node too old for {target}: need {}, running {running}",
        artifact.min_runner
    );
    let path = release_version_dir(dir, &target.to_string())?.join(&artifact.file);
    let meta = std::fs::metadata(&path).with_context(|| {
        format!("release {target} is not staged: {} is missing", path.display())
    })?;
    ensure!(
        meta.is_file() && meta.len() == artifact.size,
        "release {target} is staged with wrong size: got {}, expected {}",
        meta.len(),
        artifact.size
    );
    let mut file =
        std::fs::File::open(&path).with_context(|| format!("open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("read {}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual = hex::encode(hasher.finalize());
    ensure!(
        actual == artifact.sha256.to_lowercase(),
        "release {target} is staged with wrong sha256"
    );
    let mode = std::os::unix::fs::PermissionsExt::mode(&meta.permissions());
    ensure!(mode & 0o111 != 0, "release {target} is not executable");
    Ok(StagedRelease { manifest, path })
}

// ---------- stage 10a-1: publish side — release key file, hashing, seeding ----------

/// Default private release key location (DECISIONS §6): under `$HOME`,
/// outside every node directory (where `network_secret` lives) and outside
/// the repository (`*.key` is ignored by git).
pub const RELEASE_KEY_DEFAULT_RELATIVE: &str = ".config/echoeye/release.key";

/// `$HOME/<RELEASE_KEY_DEFAULT_RELATIVE>`. `Err` when `HOME` is unset — the
/// operator then has to name the key with `--key`.
pub fn default_release_key_path() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set: name the key with --key")?;
    Ok(PathBuf::from(home).join(RELEASE_KEY_DEFAULT_RELATIVE))
}

/// A fresh ed25519 release key — the same primitive as the node keygen,
/// another purpose (the signing domain keeps the two apart).
pub fn generate_release_key() -> SigningKey {
    SigningKey::generate(&mut rand::rngs::OsRng)
}

/// `echoeye release keygen`: write `key` as its 64-hex seed to `path` with
/// mode 0600 (created private, then renamed into place) and refuse to touch
/// an existing file. Returns the PUBLIC key as 64 hex chars — the only thing
/// `keygen` may print. The seed never leaves this function and the file.
pub fn write_release_key_file(path: &Path, key: &SigningKey) -> Result<String> {
    use std::os::unix::fs::OpenOptionsExt;

    ensure!(
        !path.exists(),
        "refusing to overwrite an existing release key: {}",
        path.display()
    );
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create {}", parent.display()))?;
    }
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("create {}", tmp.display()))?;
    std::io::Write::write_all(&mut file, hex::encode(key.to_bytes()).as_bytes())
        .with_context(|| format!("write {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("rename to {}", path.display()))?;
    Ok(hex::encode(key.verifying_key().to_bytes()))
}

/// `release publish --key <path>`: load the private key. Fail-closed: a
/// missing or non-regular file, any group/other permission bit (not 0600),
/// non-hex or a length other than 32 bytes is an error. The error text never
/// carries the file contents.
pub fn load_release_key(path: &Path) -> Result<SigningKey> {
    let meta = std::fs::metadata(path)
        .with_context(|| format!("release key {} is unreadable", path.display()))?;
    ensure!(meta.is_file(), "release key {} is not a regular file", path.display());
    let mode = std::os::unix::fs::PermissionsExt::mode(&meta.permissions());
    ensure!(
        mode & 0o077 == 0,
        "release key {} is too open (mode {:o}); chmod 600 it first",
        path.display(),
        mode
    );
    let text =
        std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let bytes: [u8; 32] = hex::decode(text.trim())
        .context("release key is not hex")?
        .try_into()
        .map_err(|v: Vec<u8>| {
            anyhow!("release key must be 32 bytes (64 hex), got {} bytes", v.len())
        })?;
    Ok(SigningKey::from_bytes(&bytes))
}

/// Unix seconds → RFC3339 in UTC, `YYYY-MM-DDTHH:MM:SSZ` — the manifest's
/// informational `released_at` (no clock is trusted anywhere, so no time
/// crate is pulled in for one field). Calendar by Howard Hinnant's
/// `civil_from_days`.
pub fn unix_to_rfc3339(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs = unix_secs % 86_400;
    let (h, m, s) = (secs / 3_600, (secs % 3_600) / 60, secs % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mth = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mth <= 2 { y + 1 } else { y };
    format!("{y:04}-{mth:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

/// What `publish_local` produced: the signed manifest, its envelope and the
/// seeded copy under `releases/<version>/`.
#[derive(Debug, Clone)]
pub struct PublishedRelease {
    pub manifest: ReleaseManifest,
    pub announce: ReleaseAnnounce,
    /// `<dir>/releases/<version>/<file>` — in place before anything is announced.
    pub file: PathBuf,
}

/// Publish side (DECISIONS §7, answer 7), the local half of `echoeye release
/// publish`: hash `artifact`, build the one-artifact manifest for `target`
/// and `version`, sign it with `key`, then copy the artifact to
/// `<dir>/releases/<version>/echoeye` (tmp + 0755 + rename; the copy is
/// re-hashed). The seed node's daemon takes it from here: `check_seeded_file`
/// on `POST /api/release/announce`, the neighbours over `GET
/// /api/release/bin`. `version` and `min_runner` must be strict semver;
/// `min_runner` is the oldest node version whose updater may install it.
/// Nothing here talks to the network or prints anything.
pub fn publish_local(
    dir: &Path,
    artifact: &Path,
    version: &str,
    key: &SigningKey,
    target: &str,
    min_runner: &str,
) -> Result<PublishedRelease> {
    use std::os::unix::fs::PermissionsExt;

    let version = semver::Version::parse(version).context("bad release version")?;
    semver::Version::parse(min_runner).context("bad min_runner")?;
    ensure!(
        !target.is_empty() && !target.contains('/') && !target.contains(' '),
        "bad target triple {target:?}"
    );
    let (size, sha256) = hash_file(artifact)?;
    ensure!(size > 0, "artifact {} is empty", artifact.display());
    let manifest = ReleaseManifest {
        format: MANIFEST_FORMAT,
        version: version.to_string(),
        released_at: unix_to_rfc3339(unix_now()),
        key_id: key_id(&key.verifying_key()),
        artifacts: vec![PlatformArtifact {
            target: target.to_string(),
            file: RELEASE_BIN_DEFAULT.to_string(),
            size,
            sha256,
            min_runner: min_runner.to_string(),
        }],
    };
    let announce = sign_manifest(&manifest, key)?;
    let dir_version = release_version_dir(dir, &version.to_string())?;
    std::fs::create_dir_all(&dir_version)
        .with_context(|| format!("create {}", dir_version.display()))?;
    let file = dir_version.join(RELEASE_BIN_DEFAULT);
    let tmp = dir_version.join(format!("{RELEASE_BIN_DEFAULT}.seed.tmp"));
    std::fs::copy(artifact, &tmp)
        .with_context(|| format!("copy {} to {}", artifact.display(), tmp.display()))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))
        .with_context(|| format!("chmod 755 {}", tmp.display()))?;
    std::fs::rename(&tmp, &file)
        .with_context(|| format!("rename to {}", file.display()))?;
    let (copied_size, copied_sha) = hash_file(&file)?;
    ensure!(
        copied_size == size && copied_sha == manifest.artifacts[0].sha256,
        "the seeded copy {} does not match the artifact",
        file.display()
    );
    Ok(PublishedRelease { manifest, announce, file })
}

/// Daemon side of the seed (`POST /api/release/announce`, stage 10a-2): the
/// manifest's artifact for THIS platform must already lie in
/// `<dir>/releases/<version>/<file>` with the signed size and sha256 and an
/// execute bit — the announce only vouches for what is on disk. Returns the
/// file's path; every failure says which check did not hold.
pub fn check_seeded_file(dir: &Path, manifest: &ReleaseManifest) -> Result<PathBuf> {
    let artifact = manifest.platform_artifact()?;
    let path = release_version_dir(dir, &manifest.version)?.join(&artifact.file);
    let meta = std::fs::metadata(&path).with_context(|| {
        format!(
            "release {} is not seeded: {} is missing",
            manifest.version,
            path.display()
        )
    })?;
    ensure!(
        meta.is_file() && meta.len() == artifact.size,
        "release {} is seeded with wrong size: got {}, expected {}",
        manifest.version,
        meta.len(),
        artifact.size
    );
    let (_, actual) = hash_file(&path)?;
    ensure!(
        actual == artifact.sha256.to_lowercase(),
        "release {} is seeded with wrong sha256",
        manifest.version
    );
    let mode = std::os::unix::fs::PermissionsExt::mode(&meta.permissions());
    ensure!(mode & 0o111 != 0, "release {} is not executable", manifest.version);
    Ok(path)
}

/// `(size, lowercase hex sha256)` of a file, streamed in 64 KiB chunks —
/// the artifact at publish time and its copy on the seed node.
pub fn hash_file(path: &Path) -> Result<(u64, String)> {
    use std::io::Read;

    let mut file =
        std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("read {}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size += n as u64;
    }
    Ok((size, hex::encode(hasher.finalize())))
}

/// Drop old release directories so that at most `keep` remain in total
/// (DECISIONS §12: `current` + `previous` + [`RELEASES_KEEP_DEFAULT`]).
/// Never touched, whatever `keep` says: the versions `current` and
/// `previous` point at, every version in `extra_protected`, and everything
/// under `releases/` that is not a `releases/<semver>/` directory —
/// markers, `*.part`, stray files ([`release_dirs`] never lists them).
/// Oldest unprotected first; returns what was removed, oldest first.
/// `keep = 0` removes every unprotected directory.
pub fn prune_releases(
    dir: &Path,
    keep: usize,
    extra_protected: &[semver::Version],
) -> Result<Vec<semver::Version>> {
    let all = release_dirs(dir)?;
    let protected: Vec<semver::Version> = current_version(dir)?
        .into_iter()
        .chain(previous_version(dir)?)
        .chain(extra_protected.iter().cloned())
        .collect();
    // Newest first, so `pop` takes the oldest.
    let mut unprotected: Vec<semver::Version> = all
        .iter()
        .filter(|v| !protected.contains(*v))
        .cloned()
        .collect();
    let mut remaining = all.len();
    let mut removed = Vec::new();
    while remaining > keep {
        let Some(old) = unprotected.pop() else {
            break;
        };
        let path = release_version_dir(dir, &old.to_string())?;
        std::fs::remove_dir_all(&path)
            .with_context(|| format!("remove {}", path.display()))?;
        remaining -= 1;
        removed.push(old);
    }
    Ok(removed)
}

// ---------------------------------------------------------------------------
// Update state machine (DECISIONS.md §3–4) — the pure part, stage 6a.
//
// Everything from here to `mod tests` is I/O-free: no files, no processes,
// no clock. Time is only the `now_secs` argument. The file markers
// `.pending`/`.attempt`, the restart, the health gate itself and the
// `update-state.json` read/write are stage 6b — it calls [`update_step`]
// with the facts it observed. `[update]` config, the update loop and
// `relstat` in gossip are stages 7–8.
// ---------------------------------------------------------------------------

/// Serde adapter: `semver::Version` ⇄ JSON string `"0.3.0"` — the same wire
/// form the `semver/serde` feature gives. The feature is NOT enabled in
/// Cargo.toml (and stage 6a may not touch it), so the adapter is local.
mod version_json {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &semver::Version, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<semver::Version, D::Error> {
        let s = String::deserialize(d)?;
        semver::Version::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Serde adapter: `Option<semver::Version>` ⇄ `"0.3.0" | null`.
mod version_opt_json {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        v: &Option<semver::Version>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match v {
            Some(v) => s.serialize_some(&v.to_string()),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<semver::Version>, D::Error> {
        let s: Option<String> = Option::deserialize(d)?;
        s.map(|s| semver::Version::parse(&s).map_err(serde::de::Error::custom))
            .transpose()
    }
}

/// Serde adapter: `Vec<semver::Version>` ⇄ `["0.3.0", ...]`.
mod version_vec_json {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[semver::Version], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(v.iter().map(ToString::to_string))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<semver::Version>, D::Error> {
        let xs: Vec<String> = Vec::deserialize(d)?;
        xs.iter()
            .map(|x| semver::Version::parse(x).map_err(serde::de::Error::custom))
            .collect()
    }
}

/// Update policy of THIS node (`[update] mode`, read in stage 7). There is
/// no `off`: `manual` is its replacement — such a node downloads nothing
/// and never installs on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum UpdateMode {
    /// Download, apply and restart without a human.
    Auto,
    /// Download and verify; the switch is the operator's `release apply <v>`.
    Staged,
    /// Nothing is downloaded or installed on its own.
    #[default]
    Manual,
}

/// Node state in the update diagram (DECISIONS.md §3). JSON is kebab-case.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReleaseState {
    /// Nothing to do; the next `Tick` re-evaluates gossip.
    #[default]
    Idle,
    /// Target chosen, waiting for the wave (DECISIONS §4, rules Б→П→F→Ж).
    Waiting,
    /// A stream from one of the sources is in progress.
    Downloading,
    /// `releases/<target>/` verified; waiting for the moment to apply.
    Staged,
    /// Candidate: `current` switched, process restarted, health gate running.
    Pending,
    /// Gate passed; running the target.
    Healthy,
    /// Gate failed: `current` goes back to `previous`, a restart follows.
    RollingBack,
    /// Running `previous` after a rollback.
    RolledBack,
    /// The newest manifest is not eligible (`reason` = the first false
    /// condition); re-evaluated on every `Tick`.
    Blocked,
    /// Download failed for good: attempts used up and ≥ 2 bad sources.
    Failed,
}

impl ReleaseState {
    /// Every state, in the order the enum lists them — for round-trip tests.
    pub const ALL: [ReleaseState; 10] = [
        ReleaseState::Idle,
        ReleaseState::Waiting,
        ReleaseState::Downloading,
        ReleaseState::Staged,
        ReleaseState::Pending,
        ReleaseState::Healthy,
        ReleaseState::RollingBack,
        ReleaseState::RolledBack,
        ReleaseState::Blocked,
        ReleaseState::Failed,
    ];

    /// The JSON spelling of the state (same strings as serde's kebab-case).
    pub fn as_str(&self) -> &'static str {
        match self {
            ReleaseState::Idle => "idle",
            ReleaseState::Waiting => "waiting",
            ReleaseState::Downloading => "downloading",
            ReleaseState::Staged => "staged",
            ReleaseState::Pending => "pending",
            ReleaseState::Healthy => "healthy",
            ReleaseState::RollingBack => "rolling-back",
            ReleaseState::RolledBack => "rolled-back",
            ReleaseState::Blocked => "blocked",
            ReleaseState::Failed => "failed",
        }
    }
}

/// How the last attempt on a version ended — `relstat.attempt.outcome`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AttemptOutcome {
    /// Health gate passed.
    Healthy,
    /// Gate failed, or a restart landed on `previous` before it passed.
    RolledBack,
    /// The download never verified.
    Failed,
}

/// `pending` in `update-state.json`: written BEFORE the restart. On start,
/// `running == pending.version` means "I am the candidate, run the gate";
/// anything else means the guard or the operator already returned
/// `previous`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingMarker {
    /// The version being tried.
    #[serde(with = "version_json")]
    pub version: semver::Version,
    /// When the marker was written, unix secs.
    pub since: u64,
}

/// `last_attempt` in `update-state.json` — the source of `relstat.attempt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptRecord {
    /// The version that was tried.
    #[serde(with = "version_json")]
    pub version: semver::Version,
    /// How it ended.
    pub outcome: AttemptOutcome,
    /// Why it ended so (gate reason, download error...).
    pub reason: String,
    /// When the outcome was recorded, unix secs.
    pub at: u64,
}

/// `attempt` in `relstat` — version and outcome only; the reason stays local.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeAttempt {
    /// The version that was tried.
    #[serde(with = "version_json")]
    pub version: semver::Version,
    /// How it ended.
    pub outcome: AttemptOutcome,
}

/// `<dir>/update-state.json` (DECISIONS.md §3): written only by the daemon
/// (tmp + rename) at every transition, read at start and for `status`; the
/// launcher reads `pending` but writes only its own `.attempt` counter.
/// No `deny_unknown_fields`; every field has a default, so an older or
/// newer file still loads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateState {
    /// Current state of the diagram.
    #[serde(default)]
    pub state: ReleaseState,
    /// The version being worked on.
    #[serde(default, with = "version_opt_json")]
    pub target: Option<semver::Version>,
    /// Candidate marker — `Some` only between the switch and the end of the
    /// gate.
    #[serde(default)]
    pub pending: Option<PendingMarker>,
    /// Rollback target; `releases/<previous>/` must exist.
    #[serde(default, with = "version_opt_json")]
    pub previous: Option<semver::Version>,
    /// Outcome of the last attempt; kept after `pending` is cleared.
    #[serde(default)]
    pub last_attempt: Option<AttemptRecord>,
    /// Local deny-list: versions with a rolled-back/failed outcome, until
    /// `release unblock <v>` or a newer version.
    #[serde(default, with = "version_vec_json")]
    pub blocked: Vec<semver::Version>,
    /// Reason of the current state — for `status` and the UI.
    #[serde(default)]
    pub reason: String,
    /// When the `target` manifest first appeared — the fallback timer's
    /// anchor (DECISIONS §4).
    #[serde(default)]
    pub target_seen_at: Option<u64>,
    /// When the file was last written, unix secs.
    #[serde(default)]
    pub updated_at: u64,
}

impl UpdateState {
    /// A fresh document: `Idle`, everything empty, written at `now_secs`.
    pub fn new(now_secs: u64) -> UpdateState {
        UpdateState {
            state: ReleaseState::Idle,
            target: None,
            pending: None,
            previous: None,
            last_attempt: None,
            blocked: Vec::new(),
            reason: String::new(),
            target_seen_at: None,
            updated_at: now_secs,
        }
    }

    /// This node's `relstat` for the gossip snapshot (DECISIONS §2):
    /// `attempt` comes from `last_attempt`; `wait_reason` is the state's
    /// `reason` in `Waiting`/`Blocked` (when non-empty), else `None`.
    pub fn relstat(
        &self,
        running: &semver::Version,
        have: Vec<semver::Version>,
        mode: UpdateMode,
        wave: u32,
    ) -> NodeReleaseStatus {
        let attempt = self.last_attempt.as_ref().map(|a| NodeAttempt {
            version: a.version.clone(),
            outcome: a.outcome,
        });
        let wait_reason = match self.state {
            ReleaseState::Waiting | ReleaseState::Blocked if !self.reason.is_empty() => {
                Some(self.reason.clone())
            }
            _ => None,
        };
        NodeReleaseStatus {
            running: running.clone(),
            have,
            mode,
            wave,
            attempt,
            wait_reason,
        }
    }
}

/// `relstat` of a node in the gossip snapshot (DECISIONS §2): what it runs,
/// what it has verified on disk, and why it waits. An absent field is a
/// legacy node (< 0.3.0); readers are lenient (`None` on an unknown shape).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeReleaseStatus {
    /// What the node is running right now (the only required field).
    #[serde(with = "version_json")]
    pub running: semver::Version,
    /// Verified `releases/<v>/` directories, staged ones included.
    #[serde(default, with = "version_vec_json")]
    pub have: Vec<semver::Version>,
    /// The node's update policy.
    #[serde(default)]
    pub mode: UpdateMode,
    /// The node's rollout wave (0 opens the mesh).
    #[serde(default)]
    pub wave: u32,
    /// Outcome of the node's last attempt on some version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<NodeAttempt>,
    /// Why the node is waiting or blocked; neighbours see it too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_reason: Option<String>,
}

/// A neighbour's `relstat` reduced to what the wave gate and the release
/// report need — a view, no serde.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerRelstat {
    /// Peer id, for `reason` texts.
    pub node: String,
    pub wave: u32,
    pub running: semver::Version,
    /// Verified `releases/<v>/` of the peer — the source pick by `have` (not in 8a).
    pub have: Vec<semver::Version>,
    pub attempt: Option<NodeAttempt>,
    /// The peer's update policy (`relstat.mode`) — for the operator report.
    pub mode: UpdateMode,
    /// Why the peer waits or is blocked (`relstat.wait_reason`).
    pub wait_reason: Option<String>,
}

impl PeerRelstat {
    /// Build the view from a peer's full `relstat`.
    pub fn new(node: impl Into<String>, status: &NodeReleaseStatus) -> PeerRelstat {
        PeerRelstat {
            node: node.into(),
            wave: status.wave,
            running: status.running.clone(),
            have: status.have.clone(),
            attempt: status.attempt.clone(),
            mode: status.mode,
            wait_reason: status.wait_reason.clone(),
        }
    }
}

/// Own node's block of the release status report (stage 8c-1, DECISIONS §8):
/// what runs, what is the newest known manifest, where the update diagram is
/// and what it waits for. One struct for every operator surface — the
/// `release` key of `/api/health`, `GET /api/release/status`, the CLI and the
/// UI — so none of them derives the values its own way.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseOwnBlock {
    /// Version of THIS binary (`relstat.running`).
    #[serde(with = "version_json")]
    pub running: semver::Version,
    /// Newest known signed manifest, regardless of pin/mode.
    #[serde(with = "version_opt_json")]
    pub latest: Option<semver::Version>,
    /// Current state of the update diagram.
    pub state: ReleaseState,
    /// The version being worked on (`update-state.target`).
    #[serde(with = "version_opt_json")]
    pub target: Option<semver::Version>,
    /// Rollback target (`update-state.previous`).
    #[serde(with = "version_opt_json")]
    pub previous: Option<semver::Version>,
    /// Candidate marker — `Some` only between the switch and the end of the gate.
    pub pending: Option<PendingMarker>,
    /// Update policy of this node.
    pub mode: UpdateMode,
    /// Rollout wave of this node.
    pub wave: u32,
    /// Verified `releases/<v>/` directories on this node.
    #[serde(with = "version_vec_json")]
    pub have: Vec<semver::Version>,
    /// Outcome of the last attempt on some version.
    pub attempt: Option<NodeAttempt>,
    /// Why the node is waiting or blocked.
    pub wait_reason: Option<String>,
    /// `key_id` of the baked release pubkey (`None` = dev build).
    pub key_id: Option<String>,
}

/// One row of the node table in the release status report (stage 8c-1):
/// one per `cfg.nodes` entry, sorted by id. `version` is ready-made text for
/// the CLI and the UI (exact version, `<v> (legacy)` or `legacy (<0.3.0)`);
/// `legacy` = the node sent no `relstat`; "waits" is a non-empty `wait_reason`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseNodeRow {
    /// Node id from the config.
    pub id: u32,
    /// Node name from the config.
    pub name: String,
    /// This row is the node answering the request.
    pub is_self: bool,
    /// Exact running version; `None` when a legacy node's version is unknown.
    #[serde(with = "version_opt_json")]
    pub running: Option<semver::Version>,
    /// No `relstat` from this node — a binary older than 0.3.0.
    pub legacy: bool,
    /// Text for the CLI and the UI (exact version or a `legacy` label).
    pub version: String,
    /// Verified `releases/<v>/` directories of the node; empty for legacy.
    #[serde(with = "version_vec_json")]
    pub have: Vec<semver::Version>,
    /// Update policy of the node; `None` for legacy.
    pub mode: Option<UpdateMode>,
    /// Rollout wave of the node; `None` for legacy.
    pub wave: Option<u32>,
    /// Outcome of the node's last attempt on some version.
    pub attempt: Option<NodeAttempt>,
    /// Why the node is waiting or blocked.
    pub wait_reason: Option<String>,
    /// `latest` is known and `running` is absent or older than it.
    pub behind: bool,
    /// The last attempt on `latest` ended in a rollback or a download failure.
    pub failed: bool,
}

/// Full release status report (stage 8c-1): the answer of
/// `GET /api/release/status` and of `NodeClient::release_status`. `latest` is
/// the newest known manifest, `own` is absent until the update loop has
/// published something, `nodes` holds a row per configured node; the counters
/// are the number of rows with `behind` / `failed` set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseStatusReport {
    /// Newest known signed manifest, regardless of pin/mode.
    #[serde(with = "version_opt_json")]
    pub latest: Option<semver::Version>,
    /// Own node's block; `None` = the update loop published nothing yet.
    pub own: Option<ReleaseOwnBlock>,
    /// One row per `cfg.nodes` entry (own row only when `own` is set), by id.
    pub nodes: Vec<ReleaseNodeRow>,
    /// Rows with `behind == true`.
    pub behind_count: usize,
    /// Rows with `failed == true`.
    pub failed_count: usize,
}

/// Download attempts per round before the sources count as exhausted
/// (DECISIONS §3: «остались источники или попытки (< 3)»).
pub const UPDATE_MAX_ATTEMPTS: usize = 3;

/// Sources that gave a non-matching `sha256`/`size` before the target is
/// declared `failed` (DECISIONS §3: «≥ 2 источников»).
pub const UPDATE_BAD_SOURCES_TO_FAIL: usize = 2;

/// A release manifest gossip brought, reduced to the facts the state
/// machine decides on (stage 7 fills it from the verified manifest and this
/// node's configuration).
#[derive(Debug, Clone)]
pub struct CandidateFacts {
    /// The manifest's version — the install target.
    pub version: semver::Version,
    /// `min_runner` of this platform's artifact.
    pub min_runner: semver::Version,
    /// `release pin <v>`, if set.
    pub pin: Option<semver::Version>,
    /// A release pubkey was baked into this binary.
    pub has_key: bool,
    /// The manifest carries an artifact for this node's platform.
    pub artifact_for_platform: bool,
}

/// What the daemon observed while feeding an event to [`update_step`] —
/// the only inputs besides the state itself. No I/O happens here: stage 6b
/// reads the files and the clock and fills this in.
#[derive(Debug, Clone)]
pub struct StepFacts {
    /// Version of the running binary.
    pub running: semver::Version,
    /// This node's update policy.
    pub mode: UpdateMode,
    /// Now, unix secs — the only clock the state machine sees.
    pub now_secs: u64,
    /// Content of `releases/.attempt` (the launcher's restart counter).
    pub attempt: Option<u32>,
    /// The verified manifest candidate; `None` when gossip brought none.
    pub candidate: Option<CandidateFacts>,
    /// The wave gate's verdict (stage 6b calls [`wave_gate`] first).
    pub wave_ready: bool,
    /// The wave gate's reason (empty when ready).
    pub wave_reason: String,
    /// Whether `EM_UNIT_NAME` is set, i.e. an automatic restart is possible.
    pub unit_name_set: bool,
    /// Whether `releases/<running>/` exists on disk, i.e. a rollback target.
    pub rollback_available: bool,
}

/// What happened since the previous step — the event half of
/// `step(состояние, событие, факты)`.
#[derive(Debug, Clone)]
pub enum UpdateEvent {
    /// The daemon started; main/cli read the markers and reports them.
    Started,
    /// One iteration of the update loop (15 s).
    Tick,
    /// The download stream finished and `size`/`sha256` matched.
    DownloadFinished,
    /// The stream broke or did not match.
    DownloadFailed {
        /// Why: hash/size mismatch, connection error...
        reason: String,
        /// Sources not tried yet in this round.
        sources_left: usize,
        /// Attempts already used in this round.
        attempts_used: usize,
        /// Sources that gave a non-matching `sha256`/`size` so far.
        bad_sources: usize,
    },
    /// The operator ran `release apply <v>`.
    ApplyRequested,
    /// The health gate finished (stage 6b runs it and reports here).
    HealthGate {
        /// Whether every gate item passed within `health_secs`.
        passed: bool,
        /// Why it failed; may be empty on success.
        reason: String,
    },
    /// The operator ran `release unblock <v>`.
    Unblock(semver::Version),
}

/// Is the manifest candidate eligible as a target? `Ok(None)` = nothing to
/// do (no candidate, or not newer than `running`); `Err(reason)` = the first
/// false condition, checked in the order of DECISIONS §3 (row «любое
/// условие ложно»); `Ok(Some(_))` = eligible.
fn evaluate_candidate<'a>(
    state: &UpdateState,
    facts: &'a StepFacts,
) -> Result<Option<&'a CandidateFacts>, String> {
    let Some(candidate) = facts.candidate.as_ref() else {
        return Ok(None);
    };
    if candidate.version <= facts.running {
        return Ok(None);
    }
    if !matches!(facts.mode, UpdateMode::Auto | UpdateMode::Staged) {
        return Err("manual: режим manual — узел не обновляется сам".into());
    }
    if !candidate.has_key {
        return Err("нет ключа: бинарь собран без pubkey".into());
    }
    if facts.running < candidate.min_runner {
        return Err(format!("too old: нужно ≥ {}", candidate.min_runner));
    }
    if !candidate.artifact_for_platform {
        return Err("нет артефакта для платформы этой ноды".into());
    }
    if state.blocked.contains(&candidate.version) {
        return Err(format!(
            "заблокировано: {} в локальном списке (release unblock {})",
            candidate.version, candidate.version
        ));
    }
    if let Some(pin) = candidate
        .pin
        .as_ref()
        .filter(|pin| **pin != candidate.version)
    {
        return Err(format!("pin {}: цель {} не совпадает", pin, candidate.version));
    }
    Ok(Some(candidate))
}

/// Add `v` to the deny-list unless it is already there.
fn push_unique(list: &mut Vec<semver::Version>, v: semver::Version) {
    if !list.contains(&v) {
        list.push(v);
    }
}

/// Switch the copy to `Pending`: the marker points at the target, the
/// rollback target at what is running now, the reason is cleared. The
/// caller has already decided the moment (auto tick or `release apply`).
fn begin_pending(state: &mut UpdateState, facts: &StepFacts) -> Result<()> {
    let target = state
        .target
        .clone()
        .ok_or_else(|| anyhow!("begin_pending: в состоянии нет target"))?;
    state.state = ReleaseState::Pending;
    state.pending = Some(PendingMarker {
        version: target,
        since: facts.now_secs,
    });
    state.previous = Some(facts.running.clone());
    state.reason.clear();
    Ok(())
}

/// One pure transition of the update state machine —
/// `step(состояние, событие, факты)` of DECISIONS §3. The input is not
/// mutated: a copy is edited and returned with `updated_at = now_secs`.
/// An event that does not apply to the current state is an `Err` naming
/// both; so is a state that lacks `target` where the transition needs it.
///
/// File and process work that stage 6b wraps around the transitions it
/// gets back (DECISIONS §3, rows 113–117):
/// - → `Pending` (auto `Tick` or `ApplyRequested` from `Staged`): write
///   `update-state.json` and `releases/.pending`, delete `releases/.attempt`,
///   move `previous` to the old `current`, switch `current →
///   releases/<target>/`, restart the unit (auto) or print the restart
///   command when `EM_UNIT_NAME` is unset; for a manual `release apply` the
///   operator restarts.
/// - → `Healthy` (`HealthGate` passed): clear `pending` and `.pending`,
///   write the state, drop the former `previous/` directory, event
///   `recovered`.
/// - → `RollingBack` (`HealthGate` failed): write the state, `current →
///   previous`, restart (systemd) or exit non-zero, event `down`.
/// - → `RolledBack` at start: on the `pending != running` path the daemon
///   removes `.attempt`; after `RollingBack` nothing is left to do — the
///   candidate already wrote `last_attempt` and cleared `pending`.
pub fn update_step(
    state: &UpdateState,
    event: UpdateEvent,
    facts: &StepFacts,
) -> Result<UpdateState> {
    let mut next = state.clone();
    let now = facts.now_secs;
    match event {
        UpdateEvent::Started => match next.pending.as_ref() {
            // I am the candidate: the health gate starts in stage 6b.
            Some(p) if p.version == facts.running => next.state = ReleaseState::Pending,
            Some(p) => {
                let version = p.version.clone();
                next.state = ReleaseState::RolledBack;
                next.last_attempt = Some(AttemptRecord {
                    version: version.clone(),
                    outcome: AttemptOutcome::RolledBack,
                    reason: "restarted on previous before health gate passed".into(),
                    at: now,
                });
                next.pending = None;
                next.reason = format!(
                    "откат: рестарт на previous до прохождения гейта ({version})"
                );
                push_unique(&mut next.blocked, version);
            }
            None if next.state == ReleaseState::RollingBack => {
                next.state = ReleaseState::RolledBack;
            }
            None => {
                next.state = ReleaseState::Idle;
                next.reason.clear();
            }
        },

        UpdateEvent::Tick => match next.state {
            ReleaseState::Idle
            | ReleaseState::Healthy
            | ReleaseState::RolledBack
            | ReleaseState::Failed
            | ReleaseState::Blocked => {
                match evaluate_candidate(&next, facts) {
                    Ok(None) => {
                        if next.state == ReleaseState::Blocked {
                            next.state = ReleaseState::Idle;
                            next.reason.clear();
                        }
                    }
                    Ok(Some(c)) => {
                        next.state = ReleaseState::Waiting;
                        next.target = Some(c.version.clone());
                        if next.target_seen_at.is_none() {
                            next.target_seen_at = Some(now);
                        }
                        next.reason.clear();
                    }
                    Err(reason) => {
                        // `evaluate_candidate` only errs with a candidate that
                        // is newer than `running`.
                        let Some(v) = facts.candidate.as_ref().map(|c| c.version.clone()) else {
                            bail!("update_step: Tick без кандидата дал Blocked");
                        };
                        next.state = ReleaseState::Blocked;
                        next.target = Some(v);
                        if next.target_seen_at.is_none() {
                            next.target_seen_at = Some(now);
                        }
                        next.reason = reason;
                    }
                }
            }
            ReleaseState::Waiting => {
                match evaluate_candidate(&next, facts) {
                    Err(reason) => {
                        next.state = ReleaseState::Blocked;
                        next.reason = reason;
                    }
                    Ok(None) => {}
                    Ok(Some(_)) => {
                        if facts.wave_ready {
                            next.state = ReleaseState::Downloading;
                            next.reason.clear();
                        } else if facts.wave_reason.is_empty() {
                            next.reason = "жду волну".into();
                        } else {
                            next.reason = facts.wave_reason.clone();
                        }
                    }
                }
            }
            ReleaseState::Downloading => {}
            ReleaseState::Staged => {
                let Some(target) = next.target.clone() else {
                    bail!("update_step: Staged без target");
                };
                // Gossip brought a newer manifest — it wins over the staged one.
                let newer = facts
                    .candidate
                    .as_ref()
                    .filter(|c| c.version > target)
                    .map(|c| c.version.clone());
                if let Some(newer) = newer {
                    next.state = ReleaseState::Waiting;
                    next.target = Some(newer);
                    if next.target_seen_at.is_none() {
                        next.target_seen_at = Some(now);
                    }
                    next.reason.clear();
                } else if !facts.rollback_available {
                    next.state = ReleaseState::Blocked;
                    next.reason = format!(
                        "no previous release: нет releases/{}/ на диске",
                        facts.running
                    );
                } else if facts.mode == UpdateMode::Manual {
                    next.reason = format!("manual: примените руками — release apply {target}");
                } else if facts.mode == UpdateMode::Staged {
                    next.reason = format!("staged: примените руками — release apply {target}");
                } else if !facts.wave_ready {
                    next.reason = if facts.wave_reason.is_empty() {
                        "жду волну".into()
                    } else {
                        facts.wave_reason.clone()
                    };
                } else if !facts.unit_name_set {
                    next.reason =
                        format!("нет EM_UNIT_NAME: рестарт руками — release apply {target}");
                } else {
                    begin_pending(&mut next, facts)?;
                }
            }
            ReleaseState::Pending | ReleaseState::RollingBack => {}
        },

        UpdateEvent::DownloadFinished => {
            ensure!(
                next.state == ReleaseState::Downloading,
                "update_step: DownloadFinished неприменим в состоянии {}",
                next.state.as_str()
            );
            next.state = ReleaseState::Staged;
            next.reason.clear();
        }

        UpdateEvent::DownloadFailed {
            reason,
            sources_left,
            attempts_used,
            bad_sources,
        } => {
            ensure!(
                next.state == ReleaseState::Downloading,
                "update_step: DownloadFailed неприменим в состоянии {}",
                next.state.as_str()
            );
            let target = next
                .target
                .clone()
                .ok_or_else(|| anyhow!("update_step: DownloadFailed без target"))?;
            if attempts_used >= UPDATE_MAX_ATTEMPTS && bad_sources >= UPDATE_BAD_SOURCES_TO_FAIL
            {
                next.state = ReleaseState::Failed;
                next.last_attempt = Some(AttemptRecord {
                    version: target.clone(),
                    outcome: AttemptOutcome::Failed,
                    reason: reason.clone(),
                    at: now,
                });
                push_unique(&mut next.blocked, target);
                next.reason = format!("failed: {reason}");
            } else if sources_left == 0 {
                next.state = ReleaseState::Waiting;
                next.reason = format!("нет источника: {reason}");
            } else if attempts_used >= UPDATE_MAX_ATTEMPTS {
                next.state = ReleaseState::Waiting;
                next.reason = format!("попытки исчерпаны: {reason}");
            } else {
                next.reason = format!("источник не сошёлся: {reason}; пробую следующий");
            }
        }

        UpdateEvent::ApplyRequested => {
            ensure!(
                next.state == ReleaseState::Staged,
                "update_step: ApplyRequested неприменим в состоянии {}",
                next.state.as_str()
            );
            if !facts.rollback_available {
                next.state = ReleaseState::Blocked;
                next.reason = format!(
                    "no previous release: нет releases/{}/ на диске",
                    facts.running
                );
            } else {
                // The operator's call: no mode, wave or unit check.
                begin_pending(&mut next, facts)?;
            }
        }

        UpdateEvent::HealthGate { passed, reason } => {
            ensure!(
                next.state == ReleaseState::Pending,
                "update_step: HealthGate неприменим в состоянии {}",
                next.state.as_str()
            );
            let target = next
                .target
                .clone()
                .ok_or_else(|| anyhow!("update_step: HealthGate без target"))?;
            if passed {
                let reason = if reason.is_empty() {
                    "health gate passed".to_string()
                } else {
                    reason
                };
                next.state = ReleaseState::Healthy;
                next.pending = None;
                next.last_attempt = Some(AttemptRecord {
                    version: target,
                    outcome: AttemptOutcome::Healthy,
                    reason,
                    at: now,
                });
                next.reason.clear();
            } else {
                let why = format!("откат: {reason}");
                next.state = ReleaseState::RollingBack;
                next.last_attempt = Some(AttemptRecord {
                    version: target.clone(),
                    outcome: AttemptOutcome::RolledBack,
                    reason,
                    at: now,
                });
                push_unique(&mut next.blocked, target);
                next.pending = None;
                next.reason = why;
            }
        }

        UpdateEvent::Unblock(v) => {
            // Idempotent; the next `Tick` recalculates the state.
            next.blocked.retain(|b| *b != v);
        }
    }
    next.updated_at = now;
    Ok(next)
}

/// Local soak timer of the wave gate (DECISIONS §4): starts at the first
/// observation of a lower-wave node healthy on the target, pauses while no
/// lower-wave node is visible in gossip, resets when a lower-wave node is
/// visible but nobody is healthy on the target.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SoakTracker {
    /// Seconds banked over the finished (paused) stretches.
    observed_secs: u64,
    /// When the running stretch started; `None` while paused or idle.
    healthy_since: Option<u64>,
}

impl SoakTracker {
    /// Feed one observation. `lower_wave_visible` — at least one peer of a
    /// lower wave is in gossip; `any_healthy_on_target` — at least one of
    /// those runs `target` with a `healthy` attempt.
    pub fn observe(&mut self, now_secs: u64, lower_wave_visible: bool, any_healthy_on_target: bool) {
        if any_healthy_on_target {
            if self.healthy_since.is_none() {
                self.healthy_since = Some(now_secs);
            }
        } else if lower_wave_visible {
            // Visible, but nobody healthy: the stretch starts over.
            self.observed_secs = 0;
            self.healthy_since = None;
        } else if let Some(since) = self.healthy_since.take() {
            // Lower wave gone from gossip: bank the stretch and pause.
            self.observed_secs += now_secs.saturating_sub(since);
        }
    }

    /// Banked seconds plus the running stretch, if any.
    pub fn elapsed_secs(&self, now_secs: u64) -> u64 {
        self.observed_secs
            + self
                .healthy_since
                .map_or(0, |since| now_secs.saturating_sub(since))
    }
}

/// Inputs of [`wave_gate`] — one tick's view of the mesh. All values come
/// from `update.toml` and gossip in stage 7–8; here they are arguments.
#[derive(Debug, Clone)]
pub struct WaveGateInput<'a> {
    /// The version this node is about to install.
    pub target: &'a semver::Version,
    /// This node's wave (0 opens the mesh).
    pub my_wave: u32,
    /// This node's `blocked` list.
    pub my_blocked: &'a [semver::Version],
    /// The neighbours' `relstat`, reduced.
    pub peers: &'a [PeerRelstat],
    /// Now, unix secs.
    pub now_secs: u64,
    /// When the target manifest first appeared — the fallback anchor.
    pub target_seen_at: Option<u64>,
    /// Required healthy seconds of a lower wave (default 300).
    pub soak_secs: u64,
    /// Fallback: no lower-wave node visible for this long (default 1200).
    pub fallback_secs: u64,
}

/// The wave gate's answer: go, or wait — and why (`wait_reason`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaveVerdict {
    /// Whether this node may install now.
    pub ready: bool,
    /// Empty when ready; otherwise the text for `wait_reason`.
    pub reason: String,
}

/// `running == target` and `attempt == { target, healthy }`.
fn healthy_on_target(peer: &PeerRelstat, target: &semver::Version) -> bool {
    peer.running == *target
        && matches!(
            &peer.attempt,
            Some(NodeAttempt {
                version,
                outcome: AttemptOutcome::Healthy,
            }) if version == target
        )
}

/// Wave readiness gate — DECISIONS §4 rules in order Б → П → F → Ж. Rule Б
/// overrides everything; wave 0 waits for nobody; П: a lower-wave node has
/// been healthy on the target for `soak_secs` (tracked by `soak`, which is
/// observed here on every call); F: no lower-wave node is visible at all
/// and `fallback_secs` passed since `target_seen_at`; otherwise Ж.
pub fn wave_gate(input: &WaveGateInput, soak: &mut SoakTracker) -> WaveVerdict {
    let target = input.target;
    let lower: Vec<&PeerRelstat> = input
        .peers
        .iter()
        .filter(|p| p.wave < input.my_wave)
        .collect();
    let lower_visible = !lower.is_empty();
    let any_healthy = lower.iter().any(|p| healthy_on_target(p, target));
    soak.observe(input.now_secs, lower_visible, any_healthy);

    let wait = |reason: String| WaveVerdict {
        ready: false,
        reason,
    };
    let go = WaveVerdict {
        ready: true,
        reason: String::new(),
    };

    // Б: a failed attempt anywhere, or my own deny-list.
    let bad = input.peers.iter().find_map(|p| match &p.attempt {
        Some(a)
            if a.version == *target
                && matches!(a.outcome, AttemptOutcome::Failed | AttemptOutcome::RolledBack) =>
        {
            Some((p, a.outcome))
        }
        _ => None,
    });
    if let Some((peer, outcome)) = bad {
        let what = match outcome {
            AttemptOutcome::Failed => "failed",
            _ => "rolled-back",
        };
        return wait(format!("заблокировано: {what} на ноде {}", peer.node));
    }
    if input.my_blocked.contains(target) {
        return wait(format!(
            "заблокировано: {target} в локальном списке (release unblock {target})"
        ));
    }

    // Wave 0 waits for nobody.
    if input.my_wave == 0 {
        return go;
    }

    // П: soak of a healthy lower wave.
    let elapsed = soak.elapsed_secs(input.now_secs);
    if elapsed >= input.soak_secs {
        return go;
    }

    // F: no lower wave visible at all, and enough time since the manifest.
    let since_seen = input
        .target_seen_at
        .map(|t| input.now_secs.saturating_sub(t));
    let fallback_now = match since_seen {
        Some(n) if !lower_visible && n >= input.fallback_secs => Some(n),
        _ => None,
    };
    if let Some(n) = fallback_now {
        return WaveVerdict {
            ready: true,
            reason: format!("fallback: нод младшей волны не видно, прошло {n} с"),
        };
    }

    // Ж: wait, and say why.
    if lower_visible {
        let k = lower.iter().map(|p| p.wave).min().unwrap_or(0);
        if any_healthy {
            wait(format!(
                "жду волну {k}: healthy {elapsed} с из {} с",
                input.soak_secs
            ))
        } else {
            wait(format!("жду волну {k}: нет здоровых на {target}"))
        }
    } else {
        match since_seen {
            Some(n) => {
                let remaining = input.fallback_secs.saturating_sub(n);
                wait(format!("жду: нод младшей волны не видно, fallback через {remaining} с"))
            }
            None => wait("жду: нод младшей волны не видно, время появления манифеста неизвестно".into()),
        }
    }
}

// ---------------------------------------------------------------------------
// Stage 6b-1: file I/O of the update state machine (DECISIONS §3, §5).
// Sync `std::fs` only; the async restart of the unit is stage 6b-2.
// Who writes what: `update-state.json` and `releases/.pending` — the daemon
// only (tmp + rename); `releases/.attempt` — the launcher only, here it is
// read and deleted, never written.
// ---------------------------------------------------------------------------

/// `<dir>/update-state.json` — the persisted document of the update state
/// machine.
pub const UPDATE_STATE_FILENAME: &str = "update-state.json";
/// `releases/.pending` — candidate marker, one line: `<target>`.
pub const RELEASE_PENDING_MARKER: &str = ".pending";
/// `releases/.attempt` — candidate start counter (an integer), written by
/// the launcher only.
pub const RELEASE_ATTEMPT_MARKER: &str = ".attempt";

/// Write `text` to `path` atomically (like [`save_release_cache`]): the
/// whole content goes to `<path>.tmp` first, then `rename(2)` swaps it in,
/// so a reader never sees a half-written file and a crash leaves at most a
/// stale `.tmp`. The temp name is built as a string, not with
/// `with_extension`: for a dot-name such as `.pending` that would yield a
/// different name in the same directory rather than `<path>.tmp`.
fn write_text_atomic(path: &Path, text: &str) -> Result<()> {
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    std::fs::write(&tmp, text).with_context(|| format!("write {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("rename to {}", path.display()))?;
    Ok(())
}

/// Read a small text file; `Ok(None)` when it does not exist. Any other
/// error is the caller's.
fn read_text_optional(path: &Path) -> Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

/// Delete a file; a missing file is not an error.
fn remove_file_if_exists(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("remove {}", path.display())),
    }
}

/// Path of `<dir>/update-state.json`.
pub fn update_state_path(dir: &Path) -> PathBuf {
    dir.join(UPDATE_STATE_FILENAME)
}

/// Path of `<dir>/releases/.pending`.
pub fn pending_marker_path(dir: &Path) -> PathBuf {
    dir.join(RELEASES_DIRNAME).join(RELEASE_PENDING_MARKER)
}

/// Path of `<dir>/releases/.attempt`.
pub fn attempt_marker_path(dir: &Path) -> PathBuf {
    dir.join(RELEASES_DIRNAME).join(RELEASE_ATTEMPT_MARKER)
}

/// Read `<dir>/update-state.json`. No file → a fresh `Idle` document with
/// `updated_at = 0` (nothing was written yet, so "never" is the honest
/// time). Unreadable or malformed → `Err` naming the path: the daemon must
/// not run on a guessed state.
pub fn load_update_state(dir: &Path) -> Result<UpdateState> {
    let path = update_state_path(dir);
    let Some(text) = read_text_optional(&path)? else {
        return Ok(UpdateState::new(0));
    };
    serde_json::from_str(&text).with_context(|| format!("parse {}", path.display()))
}

/// Persist `state` to `<dir>/update-state.json` — pretty JSON, tmp + rename.
pub fn save_update_state(dir: &Path, state: &UpdateState) -> Result<()> {
    let json = serde_json::to_string_pretty(state).context("serialise update state")?;
    write_text_atomic(&update_state_path(dir), &json)
}

/// Write `releases/.pending`: one line, `<target>` and `\n`. The daemon does
/// this in the same step as `pending` in `update-state.json` (DECISIONS §5);
/// the launcher reads it on every start, so it is plain text, not JSON.
pub fn write_pending_marker(dir: &Path, target: &semver::Version) -> Result<()> {
    write_text_atomic(&pending_marker_path(dir), &format!("{target}\n"))
}

/// Read `releases/.pending`. No file → `Ok(None)`; anything but one semver
/// line → `Err` — a candidate must never be guessed.
pub fn read_pending_marker(dir: &Path) -> Result<Option<semver::Version>> {
    let path = pending_marker_path(dir);
    let Some(text) = read_text_optional(&path)? else {
        return Ok(None);
    };
    let line = text.trim();
    semver::Version::parse(line)
        .map(Some)
        .with_context(|| format!("parse {} {:?} as semver", path.display(), line))
}

/// Remove `releases/.pending`; a missing file is not an error.
pub fn clear_pending_marker(dir: &Path) -> Result<()> {
    remove_file_if_exists(&pending_marker_path(dir))
}

/// Read `releases/.attempt` — the launcher's start counter (DECISIONS §5).
/// No file → `0`; anything but an integer (after trim) → `Err`.
pub fn read_attempt(dir: &Path) -> Result<u32> {
    let path = attempt_marker_path(dir);
    let Some(text) = read_text_optional(&path)? else {
        return Ok(0);
    };
    let line = text.trim();
    line.parse::<u32>()
        .with_context(|| format!("parse {} {:?} as u32", path.display(), line))
}

/// Remove `releases/.attempt`; a missing file is not an error. The daemon
/// does this when it enters `pending` (a new candidate) and when it clears
/// `pending`.
pub fn clear_attempt_marker(dir: &Path) -> Result<()> {
    remove_file_if_exists(&attempt_marker_path(dir))
}

/// How this process may be restarted. The only evidence of running under
/// systemd --user is the `EM_UNIT_NAME` environment variable
/// (DECISIONS §5, «Признак systemd — только EM_UNIT_NAME»); without it the
/// daemon never restarts itself — safe default.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RestartEnv {
    /// The systemd --user unit to restart, from `EM_UNIT_NAME`.
    pub unit_name: Option<String>,
}

impl RestartEnv {
    /// From a unit name; `None`, empty or whitespace-only → `None`.
    pub fn from_opt(unit_name: Option<String>) -> RestartEnv {
        RestartEnv {
            unit_name: unit_name.filter(|unit| !unit.trim().is_empty()),
        }
    }

    /// From the process environment (`EM_UNIT_NAME`).
    pub fn from_env() -> RestartEnv {
        RestartEnv::from_opt(std::env::var("EM_UNIT_NAME").ok())
    }

    /// Whether a restart can be requested automatically.
    pub fn is_auto(&self) -> bool {
        self.unit_name.is_some()
    }

    /// What to do with the process after `current` has been switched;
    /// `done` names the switch for the manual case.
    fn action(&self, done: &str) -> RestartAction {
        match &self.unit_name {
            Some(unit) => RestartAction::Requested { unit: unit.clone() },
            None => RestartAction::Manual {
                command: format!("{done} (EM_UNIT_NAME не задан)"),
            },
        }
    }
}

/// What the caller must do with the process once an effect function has
/// switched `current`. The effects never restart or exit themselves: the
/// `systemctl --user restart` call is stage 6b-2, the non-zero exit is
/// the update loop's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestartAction {
    /// Restart this systemd --user unit.
    Requested { unit: String },
    /// No unit name: the operator restarts (or the caller exits non-zero);
    /// the text says what was switched.
    Manual { command: String },
}

/// Outcome of [`effects_healthy`]: the prune after a passed gate is
/// best-effort.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthyEffects {
    /// Releases removed by the prune, oldest first.
    pub pruned: Vec<semver::Version>,
    /// Why the prune did not happen; `None` when it ran.
    pub prune_error: Option<String>,
}

/// File and process effects of the transition into `Pending` (DECISIONS §3,
/// row `staged` → `pending`); `next` is what [`update_step`] returned.
/// Precheck: the state is `Pending`, `pending` is set and
/// `releases/<pending.version>/` is on disk — otherwise `Err` with the disk
/// untouched. Then, in the crash-safe order: write the state → delete
/// `.attempt` → write `.pending` → [`switch_current`] to the candidate.
/// A crash before the switch restarts the OLD binary with a live marker,
/// which on start yields `rolled-back` + `blocked` — safe; the reverse
/// order would run the NEW binary with no gate. The restart itself is
/// returned, not performed.
pub fn effects_enter_pending(
    dir: &Path,
    next: &UpdateState,
    env: &RestartEnv,
) -> Result<RestartAction> {
    ensure!(
        next.state == ReleaseState::Pending,
        "enter pending: state is {:?}, not Pending",
        next.state
    );
    let Some(pending) = next.pending.as_ref() else {
        bail!("enter pending: state is Pending but pending is unset");
    };
    let target = &pending.version;
    let vdir = release_version_dir(dir, &target.to_string())?;
    ensure!(
        vdir.is_dir(),
        "enter pending: release {target} is not on disk: {}",
        vdir.display()
    );

    save_update_state(dir, next).context("enter pending: save state")?;
    clear_attempt_marker(dir).context("enter pending: clear .attempt")?;
    write_pending_marker(dir, target).context("enter pending: write .pending")?;
    switch_current(dir, target).context("enter pending: switch current")?;
    Ok(env.action(&format!(
        "рестарт руками: current переведён на {target}"
    )))
}

/// File effects of the transition into `Healthy` (gate passed): write the
/// state → delete `.pending` → delete `.attempt` → [`prune_releases`] down
/// to [`RELEASES_KEEP_DEFAULT`], best-effort. A prune failure never fails
/// the transition — `pending` is already cleared and the node runs the new
/// version: the error goes to [`HealthyEffects::prune_error`] and `pruned`
/// is empty. No restart: the running process IS the new version.
pub fn effects_healthy(dir: &Path, next: &UpdateState) -> Result<HealthyEffects> {
    ensure!(
        next.state == ReleaseState::Healthy,
        "healthy: state is {:?}, not Healthy",
        next.state
    );
    save_update_state(dir, next).context("healthy: save state")?;
    clear_pending_marker(dir).context("healthy: clear .pending")?;
    clear_attempt_marker(dir).context("healthy: clear .attempt")?;
    match prune_releases(dir, RELEASES_KEEP_DEFAULT, &[]) {
        Ok(pruned) => Ok(HealthyEffects {
            pruned,
            prune_error: None,
        }),
        Err(e) => Ok(HealthyEffects {
            pruned: Vec::new(),
            prune_error: Some(format!("{e:#}")),
        }),
    }
}

/// File and process effects of the transition into `RollingBack` (gate
/// failed); `next` is what [`update_step`] returned. Precheck: the state is
/// `RollingBack`, `previous` is set and `releases/<previous>/` is on disk —
/// otherwise `Err` with the disk untouched. Then, in the crash-safe order:
/// [`switch_current`] to `previous` → write the state → delete `.pending`
/// and `.attempt`. A crash before the state is written restarts `previous`
/// with a live marker, which on start yields `rolled-back` — safe.
/// `switch_current` moves the `previous` link onto the former `current`
/// (the failed candidate) — the stage 5 behaviour, kept on purpose. The
/// restart (or the non-zero exit) is returned, not performed.
pub fn effects_rolling_back(
    dir: &Path,
    next: &UpdateState,
    env: &RestartEnv,
) -> Result<RestartAction> {
    ensure!(
        next.state == ReleaseState::RollingBack,
        "rolling back: state is {:?}, not RollingBack",
        next.state
    );
    let Some(previous) = next.previous.as_ref() else {
        bail!("rolling back: state is RollingBack but previous is unset");
    };
    let vdir = release_version_dir(dir, &previous.to_string())?;
    ensure!(
        vdir.is_dir(),
        "rolling back: release {previous} is not on disk: {}",
        vdir.display()
    );

    switch_current(dir, previous).context("rolling back: switch current")?;
    save_update_state(dir, next).context("rolling back: save state")?;
    clear_pending_marker(dir).context("rolling back: clear .pending")?;
    clear_attempt_marker(dir).context("rolling back: clear .attempt")?;
    Ok(env.action(&format!(
        "выход с кодом ≠ 0: current возвращён на {previous}"
    )))
}

// ---------------------------------------------------------------------------
// Stage 6b-2: the start of the daemon and the health gate (DECISIONS §3, §5).
// The async half of 6b: the sync layer above does the file work, this block
// decides WHEN — the `health_secs` window after the candidate started — and
// wraps the effects around the two transitions it feeds (`Started`,
// `HealthGate`). The effects never end the process: the gate returns a
// `GateOutcome` and the caller (cli::run) acts on it. The update loop and
// `Tick` are stage 7.
// ---------------------------------------------------------------------------

/// Length of the health gate window, secs: every item must be satisfied
/// within this time from the daemon's start (DECISIONS «Health-гейт»).
pub const HEALTH_GATE_SECS: u64 = 120;
/// The process must have stayed alive this long, secs, before the gate may
/// pass (DECISIONS: «процесс жив без паники ≥ 30 с от старта»).
pub const HEALTH_ALIVE_SECS: u64 = 30;
/// How often the gate polls its items, ms.
pub const GATE_POLL_MS: u64 = 2000;
/// Timeout of one `GET /api/health`, secs.
pub const HEALTH_CALL_TIMEOUT_SECS: u64 = 5;
/// Timeout of `systemctl --user restart`, secs (DECISIONS §5).
pub const RESTART_TIMEOUT_SECS: u64 = 30;

/// The gossip item of the health gate as the gate sees it: `true` once a
/// gossip round succeeded since the gate started. `Arc<dyn Fn>` so the gate
/// task owns the probe without generics; `None` = this node has no dialable
/// peers ([`crate::transport::has_dialable_peers`] is false) and the item
/// is skipped — a lone node never completes a round.
pub type GossipProbe = std::sync::Arc<dyn Fn() -> bool + Send + Sync>;

/// Parameters of [`run_health_gate`]. `Debug` is written by hand: a
/// `dyn Fn` probe has no `Debug`.
#[derive(Clone)]
pub struct GateOptions {
    /// `host:port` of THIS node's listener: `127.0.0.1:<listen_port>`.
    pub listen_addr: String,
    /// The gate window, secs, counted from the daemon's start.
    pub health_secs: u64,
    /// Minimum uptime before the gate may pass, secs.
    pub alive_secs: u64,
    /// Poll period, ms.
    pub poll_ms: u64,
    /// The gossip item: `None` when the node has no dialable peers.
    pub gossip: Option<GossipProbe>,
}

impl std::fmt::Debug for GateOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GateOptions")
            .field("listen_addr", &self.listen_addr)
            .field("health_secs", &self.health_secs)
            .field("alive_secs", &self.alive_secs)
            .field("poll_ms", &self.poll_ms)
            .field("gossip", &self.gossip.is_some())
            .finish()
    }
}

impl GateOptions {
    /// Production defaults: [`HEALTH_GATE_SECS`] window,
    /// [`HEALTH_ALIVE_SECS`] alive, [`GATE_POLL_MS`] poll; the gossip
    /// item is the caller's to add.
    pub fn new(listen_addr: String) -> Self {
        GateOptions {
            listen_addr,
            health_secs: HEALTH_GATE_SECS,
            alive_secs: HEALTH_ALIVE_SECS,
            poll_ms: GATE_POLL_MS,
            gossip: None,
        }
    }
}

/// What the gate decided; `reason` goes into the state machine verbatim
/// (`откат: <reason>` in `update-state.json`), so it is Russian like the
/// other reasons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateVerdict {
    /// Every item was satisfied within the window.
    pub passed: bool,
    /// Why not — the items that stayed unsatisfied; empty on success.
    pub reason: String,
}

/// One `GET /api/health` on our own listener under
/// [`HEALTH_CALL_TIMEOUT_SECS`]; `Ok` only when the JSON says
/// `status == "ok"` AND `version == pending`. The `Err` text ends up in
/// the verdict's reason, so it is Russian like the other reasons. Every
/// network failure is an `Err` — nothing here panics. Note:
/// [`crate::transport::NodeClient::health`] does not check the HTTP status;
/// a non-2xx reply is caught only through its body (axum's own 500 carries
/// none, so the JSON parse fails) — a 500 with an ok-looking body would
/// pass this check.
async fn check_local_health(
    client: &crate::transport::NodeClient,
    listen_addr: &str,
    pending: &semver::Version,
) -> Result<()> {
    let call = client.health(listen_addr);
    let value = match tokio::time::timeout(
        std::time::Duration::from_secs(HEALTH_CALL_TIMEOUT_SECS),
        call,
    )
    .await
    {
        Ok(Ok(value)) => value,
        Ok(Err(e)) => bail!("нет ответа /api/health: {e:#}"),
        Err(_) => bail!(
            "нет ответа /api/health: таймаут {} с",
            HEALTH_CALL_TIMEOUT_SECS
        ),
    };
    let status = value
        .get("status")
        .and_then(|s| s.as_str())
        .unwrap_or_default();
    let version = value
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    ensure!(
        status == "ok",
        "/api/health: status = {status:?}, ожидался \"ok\""
    );
    ensure!(
        version == pending.to_string(),
        "/api/health: version = {version:?}, ожидался {pending}"
    );
    Ok(())
}

/// Run the health gate of DECISIONS «Health-гейт» for the candidate
/// `pending`: poll every `poll_ms` until `started_at + health_secs`. Passed
/// = (the local item was satisfied at least once) AND (the gossip item was
/// satisfied at least once, or is not required) AND (`alive_secs` have
/// passed since `started_at`). Not passed = the deadline came first:
/// `reason` lists what stayed unsatisfied, with the last local error. Items
/// are sticky — one successful round is the requirement, not a streak. The
/// last poll happens at or after the deadline, so a listener that came up
/// just in time is still seen. The stand's `gate` insert (DECISIONS §11,
/// [`crate::testfail`]) is one more item that never gets satisfied; the
/// failed verdict's `reason` names it.
pub async fn run_health_gate(
    client: &crate::transport::NodeClient,
    opts: &GateOptions,
    pending: &semver::Version,
    started_at: std::time::Instant,
) -> GateVerdict {
    let deadline = started_at + std::time::Duration::from_secs(opts.health_secs);
    let alive_at = started_at + std::time::Duration::from_secs(opts.alive_secs);
    let poll = std::time::Duration::from_millis(opts.poll_ms);
    let gossip_required = opts.gossip.is_some();
    let mut local_seen = false;
    let mut local_error = String::new();
    let mut gossip_seen = false;

    loop {
        match check_local_health(client, &opts.listen_addr, pending).await {
            Ok(()) => local_seen = true,
            Err(e) => local_error = format!("{e:#}"),
        }
        if opts.gossip.as_ref().is_some_and(|probe| probe()) {
            gossip_seen = true;
        }
        let now = std::time::Instant::now();
        let alive_ok = now >= alive_at;
        let gossip_ok = !gossip_required || gossip_seen;
        if crate::testfail::gate_passes(local_seen, gossip_ok, alive_ok) {
            return GateVerdict {
                passed: true,
                reason: String::new(),
            };
        }
        if now >= deadline {
            let elapsed = now.saturating_duration_since(started_at).as_secs();
            let mut items = Vec::new();
            if !local_seen {
                if local_error.is_empty() {
                    items.push("локальный /api/health не проверен".to_string());
                } else {
                    items.push(format!("локальный /api/health: {local_error}"));
                }
            }
            if !gossip_ok {
                items.push("нет успешного gossip-раунда".to_string());
            }
            if !alive_ok {
                items.push(format!(
                    "прошло {elapsed} с, нужно {}",
                    opts.alive_secs
                ));
            }
            if let Some(item) = crate::testfail::gate_item() {
                items.push(item.to_string());
            }
            return GateVerdict {
                passed: false,
                reason: format!(
                    "health-гейт не пройден за {} с: {}",
                    opts.health_secs,
                    items.join("; ")
                ),
            };
        }
        let left = deadline.saturating_duration_since(now);
        tokio::time::sleep(poll.min(left)).await;
    }
}

/// Run `program args` detached from our stdio (all three streams to
/// `/dev/null`) and wait up to `timeout_secs` for its exit code; a process
/// outliving the timeout is killed. `Ok` only on exit code 0; `Err` names
/// the command and what happened. The selfstats.rs pattern (systemctl
/// probes), in one place for the update code.
pub async fn run_detached(program: &str, args: &[&str], timeout_secs: u64) -> Result<()> {
    use std::process::Stdio;

    let mut shown = program.to_string();
    for arg in args {
        shown.push(' ');
        shown.push_str(arg);
    }
    let run = tokio::process::Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .status();
    let status = match tokio::time::timeout(
        std::time::Duration::from_secs(timeout_secs),
        run,
    )
    .await
    {
        Ok(Ok(status)) => status,
        Ok(Err(e)) => bail!("run {shown}: {e}"),
        Err(_) => bail!("run {shown}: timed out after {timeout_secs}s"),
    };
    match status.code() {
        Some(0) => Ok(()),
        Some(code) => bail!("run {shown}: exit code {code}"),
        None => bail!("run {shown}: killed by a signal"),
    }
}

/// `systemctl --user restart <unit>` under [`RESTART_TIMEOUT_SECS`]
/// (DECISIONS §5: the exit code is not acted upon — the daemon already
/// switched `current`; the error is logged and the process runs on until
/// the next restart). Called by cli.rs and, through
/// [`default_restart_runner`], by the update loop (stage 7b-2); the tests
/// inject their own runner and exercise [`run_detached`] on `/bin/true`,
/// `/bin/false` and `sleep` instead — no test ever runs `systemctl`.
pub async fn restart_unit(unit: &str) -> Result<()> {
    run_detached(
        "systemctl",
        &["--user", "restart", unit],
        RESTART_TIMEOUT_SECS,
    )
    .await
}

/// What the daemon's start made of the markers (DECISIONS §3, rows «старт»).
#[derive(Debug, Clone)]
pub struct StartOutcome {
    /// The state after `update_step(Started)` — already saved to disk.
    pub state: UpdateState,
    /// `state == Pending`: THIS process is the candidate, the health gate
    /// applies to it.
    pub candidate: bool,
}

/// Seconds since the unix epoch — the state machine's `now_secs`.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The version of the running binary, from the crate's own `Cargo.toml`.
fn running_version() -> Result<semver::Version> {
    semver::Version::parse(env!("CARGO_PKG_VERSION")).context("parse CARGO_PKG_VERSION")
}

/// The facts the start and the gate-end steps read from disk — everything
/// the `Started` and `HealthGate` transitions need besides the state
/// itself. `now_secs` is the caller's; the rest is read here.
fn step_facts(
    dir: &Path,
    env: &RestartEnv,
    running: &semver::Version,
    now_secs: u64,
) -> Result<StepFacts> {
    Ok(StepFacts {
        running: running.clone(),
        // Stage 7 replaces this with the node's update policy.
        mode: UpdateMode::default(),
        now_secs,
        // The launcher's counter is read best-effort: a stray byte in
        // `.attempt` must not keep the daemon from starting.
        attempt: read_attempt(dir).ok(),
        candidate: None,
        wave_ready: false,
        wave_reason: String::new(),
        unit_name_set: env.is_auto(),
        rollback_available: previous_version(dir)?.is_some(),
    })
}

/// Start of the daemon, binary-releases half: read `update-state.json` and
/// the markers, feed `Started`, save the new state (always) and do the
/// file work of the `rolled-back` path — DECISIONS §3 rows 102/117: the
/// daemon that started on `previous` with a live `.pending` removes
/// `.pending` and `.attempt` (the launcher never does). A `RolledBack`
/// coming from `state == rolling-back` has no marker to remove. Then
/// either THIS process is the candidate (`Pending`: its own live marker is
/// left alone and the health gate follows) or there is nothing more here —
/// the update loop is stage 7. `running` is the version of the binary
/// that actually runs, `now_secs` the clock.
pub async fn start_update_with(
    dir: &Path,
    env: &RestartEnv,
    running: &semver::Version,
    now_secs: u64,
) -> Result<StartOutcome> {
    let state = load_update_state(dir)?;
    let marker_existed = read_pending_marker(dir)?.is_some();
    let facts = step_facts(dir, env, running, now_secs)?;
    let next = update_step(&state, UpdateEvent::Started, &facts)?;
    save_update_state(dir, &next).context("start: save state")?;
    if marker_existed && next.state == ReleaseState::RolledBack {
        clear_pending_marker(dir).context("start: clear .pending")?;
        clear_attempt_marker(dir).context("start: clear .attempt")?;
    }
    let candidate = next.state == ReleaseState::Pending;
    Ok(StartOutcome {
        state: next,
        candidate,
    })
}

/// [`start_update_with`] for the real daemon: `running` is this binary's
/// version, the clock is the system's.
pub async fn start_update(dir: &Path, env: &RestartEnv) -> Result<StartOutcome> {
    start_update_with(dir, env, &running_version()?, unix_now()).await
}

/// What the gate's end made of the transition: the file work is done, the
/// process part is the caller's (`cli::run` restarts the unit or exits).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateOutcome {
    /// Gate passed: state `healthy`, markers cleared; the running process
    /// IS the new version — nothing to do.
    Healthy,
    /// Gate failed: `current` is back on `previous`, state `rolling-back`;
    /// what to do with the process.
    RolledBack { action: RestartAction },
}

/// Feed the gate's verdict to the state machine and do the file work of
/// the transition it yields: `Healthy` → [`effects_healthy`],
/// `RollingBack` → [`effects_rolling_back`]; anything else is an `Err`
/// (`update_step` demands `Pending` and a `target`). `state` is what
/// [`start_update_with`] returned, unchanged in between; `facts` carry the
/// gate-end clock.
pub async fn finish_gate(
    dir: &Path,
    state: &UpdateState,
    verdict: GateVerdict,
    facts: &StepFacts,
    env: &RestartEnv,
) -> Result<GateOutcome> {
    let next = update_step(
        state,
        UpdateEvent::HealthGate {
            passed: verdict.passed,
            reason: verdict.reason,
        },
        facts,
    )?;
    match &next.state {
        ReleaseState::Healthy => {
            effects_healthy(dir, &next)?;
            Ok(GateOutcome::Healthy)
        }
        ReleaseState::RollingBack => {
            let action = effects_rolling_back(dir, &next, env)?;
            Ok(GateOutcome::RolledBack { action })
        }
        other => bail!("finish gate: update_step gave {other:?}, expected Healthy or RollingBack"),
    }
}

/// [`finish_gate`] with the facts read now — what the gate task in
/// `cli::run` calls: the clock is the system's, `running` is this binary.
pub async fn finish_gate_now(
    dir: &Path,
    state: &UpdateState,
    verdict: GateVerdict,
    env: &RestartEnv,
) -> Result<GateOutcome> {
    let facts = step_facts(dir, env, &running_version()?, unix_now())?;
    finish_gate(dir, state, verdict, &facts, env).await
}

// ---------------------------------------------------------------------------
// Stage 7a: local update settings, `<dir>/update.toml` (DECISIONS §9).
// A SEPARATE file, never an `[update]` section of network.toml: 0.2.0 has
// `deny_unknown_fields` on NetworkConfig, so a section written by 0.3.0
// would break 0.2.0 on the first rollback. Read by the daemon at start
// (`cli::run`, before the update loop) and written by the daemon ONLY —
// here, through `POST /api/release/mode` / `/api/release/pin`, always
// tmp + rename. persist of network.toml never touches it; it never enters
// gossip or admin_hash. The update loop, `Tick` and `StepFacts.mode` are
// stage 7b.
// ---------------------------------------------------------------------------

/// `<dir>/update.toml` — local update settings of THIS node; the daemon is
/// the only writer.
pub const UPDATE_CONFIG_FILENAME: &str = "update.toml";

/// Path of `<dir>/update.toml`.
pub fn update_config_path(dir: &Path) -> PathBuf {
    dir.join(UPDATE_CONFIG_FILENAME)
}

/// Local update settings of THIS node (DECISIONS §9). No
/// `deny_unknown_fields`: a key written by a newer binary is ignored, not a
/// reason to drop the whole file. The container-level `#[serde(default)]`
/// fills every MISSING field from [`UpdateConfig::default`] — a per-field
/// default would give `0` where the table says 9 or 300.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdateConfig {
    /// Update policy; `manual` by default — nothing is downloaded or
    /// installed on its own until the operator opts in.
    pub mode: UpdateMode,
    /// Hold THIS version: installing any other is `blocked: pin <v>`.
    /// `None` = no pin; the key is then absent from the file. The same
    /// string adapter as the versions of `update-state.json` (the
    /// `semver/serde` feature is not enabled).
    #[serde(with = "version_opt_json")]
    pub pin: Option<semver::Version>,
    /// Rollout wave of this node (DECISIONS §4); the lone node of a
    /// single-node mesh runs wave 0.
    pub wave: u32,
    /// How long the younger wave must be healthy-on-target before this
    /// node follows, secs.
    pub soak_secs: u64,
    /// Fallback wait when no younger wave is visible, secs.
    pub fallback_secs: u64,
    /// Health gate window, secs; the gate runs with [`gate_window_secs`],
    /// never shorter than [`HEALTH_ALIVE_SECS`].
    pub health_secs: u64,
}

impl Default for UpdateConfig {
    /// The table of DECISIONS §9: manual, no pin, wave 9, soak 300 s,
    /// fallback 1200 s, health window [`HEALTH_GATE_SECS`].
    fn default() -> Self {
        UpdateConfig {
            mode: UpdateMode::Manual,
            pin: None,
            wave: 9,
            soak_secs: 300,
            fallback_secs: 1200,
            health_secs: HEALTH_GATE_SECS,
        }
    }
}

/// What [`load_update_config`] read: the settings in effect plus the reason
/// they are the defaults, when the file was unusable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedConfig {
    /// The settings in effect.
    pub config: UpdateConfig,
    /// `Some(text)` when the file exists but could not be used: the node
    /// keeps ALL defaults (so it stays in `manual` — nothing starts on its
    /// own) and the caller logs the text.
    pub problem: Option<String>,
}

/// Read `<dir>/update.toml`. No file → defaults, no problem. Unreadable or
/// malformed (bad TOML, unknown `mode`, a non-semver `pin`) → ALL defaults
/// plus `problem`: a half-understood file must not switch the policy on the
/// strength of the fields that happened to parse. Never panics.
pub fn load_update_config(dir: &Path) -> LoadedConfig {
    let path = update_config_path(dir);
    let parsed = match read_text_optional(&path) {
        Ok(Some(text)) => {
            toml::from_str::<UpdateConfig>(&text).map_err(|e| format!("{}: {e}", path.display()))
        }
        Ok(None) => Ok(UpdateConfig::default()),
        Err(e) => Err(format!("{e:#}")),
    };
    match parsed {
        Ok(config) => LoadedConfig { config, problem: None },
        Err(problem) => LoadedConfig {
            config: UpdateConfig::default(),
            problem: Some(problem),
        },
    }
}

/// Write `<dir>/update.toml` atomically ([`write_text_atomic`]: the text
/// goes to `update.toml.tmp` first, then `rename(2)` swaps it in). The
/// daemon is the only writer. A missing directory is an error — it is never
/// created here.
pub fn save_update_config(dir: &Path, cfg: &UpdateConfig) -> Result<()> {
    let text = toml::to_string(cfg).context("serialize update.toml")?;
    write_text_atomic(&update_config_path(dir), &text)
}

/// The gate window to run with for `cfg`: `health_secs`, but never shorter
/// than [`HEALTH_ALIVE_SECS`] — a window the alive item alone cannot pass
/// would roll back a healthy binary.
pub fn gate_window_secs(cfg: &UpdateConfig) -> u64 {
    cfg.health_secs.max(HEALTH_ALIVE_SECS)
}

// ---------------------------------------------------------------------------
// Stage 7b-1: the update loop — `Tick`, the facts of a tick, the wave gate
// and the download up to `staged` (DECISIONS §3, §4, §7). One tick (15 s):
// re-read `update-state.json` (the daemon is its only writer, and the start
// or the gate may have rewritten it between ticks), collect the facts, feed
// `Tick` to the pure machine; on `downloading` try the sources ONE per call,
// verify the file in place and feed `DownloadFinished` / `DownloadFailed`.
// Every change is saved at once (tmp + rename). `staged` → `pending`, the
// effects and the restart are stage 7b-2; the routes, the CLI and the gossip
// `relstat` table behind `PeerSource` are stages 8–10.
// ---------------------------------------------------------------------------

/// Seconds between two ticks of the update loop (DECISIONS §4: «на каждом
/// тике update-лупа (15 с)»).
pub const UPDATE_TICK_SECS: u64 = 15;

/// Upper bound of the per-node download jitter (DECISIONS §4: 0–60 s before
/// the FIRST download attempt of a target, so one wave does not hit one
/// source at once).
pub const UPDATE_JITTER_MAX_SECS: u64 = 60;

/// How long a source that gave a non-matching `sha256`/`size` is not asked
/// again (DECISIONS §7: «пометить "bad" на 10 мин»).
pub const RELEASE_BAD_SOURCE_SECS: u64 = 600;

/// The neighbours' `relstat` as the loop sees them — a closure, so the loop
/// task owns the view without generics (like [`GossipProbe`]). Production
/// passes an empty list until stage 8 swaps in the gossip table.
pub type PeerSource = std::sync::Arc<dyn Fn() -> Vec<PeerRelstat> + Send + Sync>;

/// Parameters of the update loop. No `Debug`: a `dyn Fn` peer source has
/// none (same as [`GateOptions`]).
#[derive(Clone)]
pub struct UpdateLoopOptions {
    /// Seconds between ticks: [`UPDATE_TICK_SECS`] in production, 1 in the
    /// `spawn` test.
    pub tick_secs: u64,
    /// Upper bound of the download jitter: [`UPDATE_JITTER_MAX_SECS`] in
    /// production, 0 in tests (no real pauses).
    pub jitter_max_secs: u64,
    /// Where the neighbours' `relstat` come from.
    pub peers: PeerSource,
    /// Where the restart unit name comes from (`EM_UNIT_NAME`). The tick
    /// reads it from here — never from the environment — so tests stay
    /// clean (stage 7b-2, decision (г)).
    pub restart_env: RestartEnv,
    /// Performs the restart of a unit; [`default_restart_runner`] in
    /// production, a recording/failing one in tests (decision (д)).
    pub restart: RestartRunner,
    /// Stage 8d: whether a tick asks one legacy neighbour for its version
    /// (`UpdateLoop::clarify_legacy_version`). `true` in production, `false`
    /// in the tests — no network in a tick they did not sign up for.
    pub legacy_probe: bool,
}

impl UpdateLoopOptions {
    /// Production values: [`UPDATE_TICK_SECS`], [`UPDATE_JITTER_MAX_SECS`]
    /// and `peers`; the unit name from the environment, the real restart.
    pub fn new(peers: PeerSource) -> Self {
        UpdateLoopOptions {
            tick_secs: UPDATE_TICK_SECS,
            jitter_max_secs: UPDATE_JITTER_MAX_SECS,
            peers,
            restart_env: RestartEnv::from_env(),
            restart: default_restart_runner(),
            legacy_probe: true,
        }
    }
}

/// The signed announce reduced to the machine's [`CandidateFacts`] — `None`
/// when there is nothing to work on: no announce, a signature that does not
/// verify, a payload that is not a manifest, a malformed version or
/// `min_runner`, or a version that is not newer than `running`. None of
/// these is an alarm — an absent or old announce is a mesh's normal state,
/// and the error is dropped on purpose. With a key the manifest is read
/// through the signature only; WITHOUT one the facts still carry
/// `has_key = false`, so the machine says «нет ключа» instead of leaving
/// the node in a silent `idle` (nothing is ever downloaded that way: the
/// machine blocks before the wave gate).
fn release_candidate(
    cfg: &UpdateConfig,
    ann: Option<&ReleaseAnnounce>,
    pubkey: Option<&VerifyingKey>,
    running: &semver::Version,
) -> Option<CandidateFacts> {
    let ann = ann?;
    let manifest = match pubkey {
        Some(key) => verify_manifest(&ann.payload, &ann.sig, Some(key)).ok()?,
        None => {
            let m: ReleaseManifest = serde_json::from_str(&ann.payload).ok()?;
            if m.format != MANIFEST_FORMAT {
                return None;
            }
            m
        }
    };
    let version = semver::Version::parse(&manifest.version).ok()?;
    if version <= *running {
        return None;
    }
    let (min_runner, artifact_for_platform) = match manifest.platform_artifact() {
        Ok(a) => (semver::Version::parse(&a.min_runner).ok()?, true),
        Err(_) => (semver::Version::new(0, 0, 0), false),
    };
    Some(CandidateFacts {
        version,
        min_runner,
        pin: cfg.pin.clone(),
        has_key: pubkey.is_some(),
        artifact_for_platform,
    })
}

/// The facts of one tick — everything [`update_step`] reads besides the
/// state itself. `running` is this binary's version, `attempt` the
/// launcher's counter (best-effort, like the start facts),
/// `rollback_available` is `previous_version(dir)?.is_some()`; the
/// candidate comes from the signed announce ([`release_candidate`]). The
/// wave gate runs ONLY when there is a target version — the candidate's,
/// else `st.target` — and observes `soak` on every call (the loop keeps the
/// tracker in memory and re-creates it when the target changes); without a
/// target the gate is `ready` with an empty reason. `unit_name_set` is a
/// parameter so the facts never depend on the process environment.
#[allow(clippy::too_many_arguments)]
pub fn release_step_facts(
    dir: &Path,
    cfg: &UpdateConfig,
    st: &UpdateState,
    ann: Option<&ReleaseAnnounce>,
    pubkey: Option<&VerifyingKey>,
    peers: &[PeerRelstat],
    now_secs: u64,
    unit_name_set: bool,
    soak: &mut SoakTracker,
) -> Result<StepFacts> {
    let running = running_version()?;
    let candidate = release_candidate(cfg, ann, pubkey, &running);
    tick_facts(dir, cfg, st, running, candidate, peers, now_secs, unit_name_set, soak)
}

/// [`release_step_facts`] with the candidate already built — the loop
/// computes it first to key its soak timer by the target.
#[allow(clippy::too_many_arguments)]
fn tick_facts(
    dir: &Path,
    cfg: &UpdateConfig,
    st: &UpdateState,
    running: semver::Version,
    candidate: Option<CandidateFacts>,
    peers: &[PeerRelstat],
    now_secs: u64,
    unit_name_set: bool,
    soak: &mut SoakTracker,
) -> Result<StepFacts> {
    let target = candidate
        .as_ref()
        .map(|c| c.version.clone())
        .or_else(|| st.target.clone());
    let (wave_ready, wave_reason) = match target.as_ref() {
        Some(target) => {
            let verdict = wave_gate(
                &WaveGateInput {
                    target,
                    my_wave: cfg.wave,
                    my_blocked: &st.blocked,
                    peers,
                    now_secs,
                    target_seen_at: st.target_seen_at,
                    soak_secs: cfg.soak_secs,
                    fallback_secs: cfg.fallback_secs,
                },
                soak,
            );
            (verdict.ready, verdict.reason)
        }
        None => (true, String::new()),
    };
    Ok(StepFacts {
        running,
        mode: cfg.mode,
        now_secs,
        attempt: read_attempt(dir).ok(),
        candidate,
        wave_ready,
        wave_reason,
        unit_name_set,
        rollback_available: previous_version(dir)?.is_some(),
    })
}

/// Candidate sources of `target`: the OTHER nodes of `cfg.nodes` that can
/// be dialled at all (an address or an ssh dial — a node with neither is
/// no source, exactly as in `gossip_round`) AND whose `relstat.have` lists
/// `target` (DECISIONS §7, stage 8b): `peers` has an entry whose `node` is
/// the node's decimal id and whose `have` contains the version. A
/// neighbour without a `relstat` entry, or with a `have` without the
/// target, is no source; an entry about a node missing from `cfg.nodes`
/// (or not dialable) is no source either. Then minus the ones marked bad
/// until `now_secs`, ordered by `order_release_sources`. `seen_at_ms` is
/// the gossip evidence table, `is_parent` — `state.parent`.
pub fn release_sources(
    state: &crate::transport::NodeState,
    target: &semver::Version,
    peers: &[PeerRelstat],
    bad: &std::collections::HashMap<u32, u64>,
    now_secs: u64,
) -> Vec<crate::transport::ReleaseSource> {
    let (parent, nodes, seen) = {
        let cfg = state.cfg.read().unwrap();
        let parent = *state.parent.read().unwrap();
        let seen = state.evidence.read().unwrap().clone();
        let nodes: Vec<(u32, Option<String>, Option<crate::config::SshDial>)> = cfg
            .nodes
            .iter()
            .filter(|n| n.id != cfg.self_id)
            .filter(|n| n.address.is_some() || n.ssh.is_some())
            .map(|n| (n.id, n.address.clone(), n.ssh.clone()))
            .collect();
        (parent, nodes, seen)
    };
    let sources: Vec<crate::transport::ReleaseSource> = nodes
        .into_iter()
        .filter(|(id, _, _)| !bad.get(id).is_some_and(|until| *until > now_secs))
        .filter(|(id, _, _)| {
            peers
                .iter()
                .any(|p| p.node == id.to_string() && p.have.contains(target))
        })
        .map(|(id, address, ssh)| crate::transport::ReleaseSource {
            id,
            address,
            ssh,
            seen_at_ms: seen.get(&id).copied(),
            is_parent: parent == Some(id),
        })
        .collect();
    crate::transport::order_release_sources(sources)
}

/// What one tick did: the state before and after it, the target and the
/// state's `reason` after it (for logs, tests and `status`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TickOutcome {
    /// The state the tick started from.
    pub before: ReleaseState,
    /// The state the tick ended in.
    pub after: ReleaseState,
    /// The version being worked on, if any.
    pub target: Option<semver::Version>,
    /// The state's `reason` after the tick.
    pub reason: String,
    /// The restart this tick asked for (`staged` → `pending`, or the
    /// marker repair of a `pending` state); `None` — no switch happened.
    pub restart: Option<RestartAction>,
}

/// The event target of a binary release: `release:<version>` (DECISIONS §8;
/// the convention is documented on [`crate::events::Event`]).
pub fn release_event_target(version: &semver::Version) -> String {
    format!("release:{version}")
}

/// Turn one tick into release events (DECISIONS §8): a `Down` for
/// `release:<target>` is written if and only if the tick had a target,
/// started outside the class {`blocked`, `failed`} and ended inside it;
/// `detail` is the tick's `reason` when non-empty. Moves inside the class
/// and exits from it are not events (from `failed` the machine goes to
/// `blocked` on the next tick — a local blacklist, not a new failure); the
/// loop never writes `Recovered` (that is the health gate's verdict).
pub fn record_tick_events(
    recorder: &mut crate::events::EventRecorder,
    outcome: &TickOutcome,
    at_ms: u64,
) {
    let Some(target) = outcome.target.as_ref() else {
        return;
    };
    if matches!(outcome.before, ReleaseState::Blocked | ReleaseState::Failed)
        || !matches!(outcome.after, ReleaseState::Blocked | ReleaseState::Failed)
    {
        return;
    }
    let detail = (!outcome.reason.is_empty()).then_some(outcome.reason.as_str());
    recorder.record_confirmed(
        &release_event_target(target),
        crate::events::EventChange::Down,
        at_ms,
        detail,
    );
}

/// Turn the health gate's verdict into a release event (DECISIONS §8):
/// passed → `Recovered` without detail; failed → `Down` with
/// `rolled back: <reason>` (just `rolled back` for an empty reason).
/// Written by the VERDICT, not by the outcome of finishing the gate.
pub fn record_gate_verdict(
    recorder: &mut crate::events::EventRecorder,
    version: &semver::Version,
    passed: bool,
    reason: &str,
    at_ms: u64,
) {
    let (change, detail) = if passed {
        (crate::events::EventChange::Recovered, None)
    } else {
        let detail = if reason.is_empty() {
            "rolled back".to_string()
        } else {
            format!("rolled back: {reason}")
        };
        (crate::events::EventChange::Down, Some(detail))
    };
    recorder.record_confirmed(&release_event_target(version), change, at_ms, detail.as_deref());
}

/// The update loop's memory between ticks: the wave gate's soak timer (one
/// per target), the bad-source list, the attempt counters of the running
/// download series and the jitter already served. None of this is
/// persisted — `update-state.json` is the state, this is the working set.
pub struct UpdateLoop {
    state: std::sync::Arc<crate::transport::NodeState>,
    opts: UpdateLoopOptions,
    client: crate::transport::NodeClient,
    self_id: u32,
    soak: SoakTracker,
    /// The target `soak` counts for; a change re-creates the tracker.
    soak_target: Option<semver::Version>,
    /// Source id → unix secs until which it is not asked.
    bad_sources: std::collections::HashMap<u32, u64>,
    /// Stage 8d: the legacy node the last clarification asked — the next
    /// ask starts from the next id above it (round-robin).
    legacy_last: Option<u32>,
    /// Attempts used in the current download series (reset on every entry
    /// into `downloading`).
    attempts_used: usize,
    /// Sources of the series that gave a non-matching `sha256`/`size`.
    bad_count: usize,
    /// The target whose jitter has been served (once per target).
    jitter_target: Option<semver::Version>,
    /// Unix secs from which the first download attempt is allowed.
    jitter_until: u64,
}

/// The download jitter of THIS node for `target`: deterministic in
/// (node id, target), 0..=`max` — nodes of one wave do not hit one source
/// at once (DECISIONS §4). `max = 0` → 0 (tests).
fn jitter_secs(self_id: u32, target: &semver::Version, max: u64) -> u64 {
    use std::hash::{Hash, Hasher};
    if max == 0 {
        return 0;
    }
    let mut h = std::collections::hash_map::DefaultHasher::new();
    self_id.hash(&mut h);
    target.major.hash(&mut h);
    target.minor.hash(&mut h);
    target.patch.hash(&mut h);
    h.finish() % (max + 1)
}

impl UpdateLoop {
    /// The loop over `state` with `opts`; the download client is built here
    /// from the config's network secret and this node's id, as the gossip
    /// loop builds its own.
    pub fn new(state: std::sync::Arc<crate::transport::NodeState>, opts: UpdateLoopOptions) -> Self {
        let (secret, self_id) = {
            let cfg = state.cfg.read().unwrap();
            let secret: std::sync::Arc<str> = cfg.auth.network_secret.as_str().into();
            (secret, cfg.self_id)
        };
        UpdateLoop {
            client: crate::transport::NodeClient::new(secret, self_id),
            state,
            opts,
            self_id,
            soak: SoakTracker::default(),
            soak_target: None,
            bad_sources: std::collections::HashMap::new(),
            legacy_last: None,
            attempts_used: 0,
            bad_count: 0,
            jitter_target: None,
            jitter_until: 0,
        }
    }

    /// The node directory — the parent of `network.toml` (`persist_path`),
    /// as everywhere in the daemon; `None` for a state without a persist
    /// dir (tests, embeddings): there is nothing to loop over.
    fn dir(&self) -> Option<PathBuf> {
        self.state
            .persist_path
            .as_deref()
            .and_then(|p| p.parent())
            .map(|d| d.to_path_buf())
    }

    /// The tick's inputs, copied out under short locks: the announce, the
    /// key, the neighbours' `relstat`. No guard lives past its statement.
    fn inputs(&self) -> (Option<ReleaseAnnounce>, Option<VerifyingKey>, Vec<PeerRelstat>) {
        let ann = self.state.release.read().unwrap().clone();
        let pubkey = *self.state.release_pubkey.read().unwrap();
        let peers = (self.opts.peers.as_ref())();
        (ann, pubkey, peers)
    }

    /// Save `next` when it differs from `prev` — the daemon writes the
    /// state file after every step that changed it — and log a transition.
    /// Nothing is written when nothing changed.
    fn commit(dir: &Path, prev: &UpdateState, next: &UpdateState) -> Result<()> {
        if next == prev {
            return Ok(());
        }
        save_update_state(dir, next)
            .with_context(|| format!("save {}", update_state_path(dir).display()))?;
        if next.state != prev.state {
            tracing::info!(
                from = prev.state.as_str(),
                to = next.state.as_str(),
                target = ?next.target,
                reason = %next.reason,
                "update: state changed"
            );
        }
        Ok(())
    }

    /// A source gave a non-matching file: not asked again for
    /// [`RELEASE_BAD_SOURCE_SECS`].
    fn mark_bad(&mut self, source: u32, now_secs: u64) {
        self.bad_sources
            .insert(source, now_secs.saturating_add(RELEASE_BAD_SOURCE_SECS));
    }

    /// The sources marked bad right now, ids ascending — for `status`
    /// (stage 9) and the tests.
    pub fn bad_source_ids(&self) -> Vec<u32> {
        let mut ids: Vec<u32> = self.bad_sources.keys().copied().collect();
        ids.sort_unstable();
        ids
    }

    /// The outcome of a tick that ended in `next`.
    fn outcome(before: ReleaseState, next: &UpdateState) -> TickOutcome {
        TickOutcome {
            before,
            after: next.state,
            target: next.target.clone(),
            reason: next.reason.clone(),
            restart: None,
        }
    }

    /// The outcome of a skipped tick: nothing was read, nothing changed.
    fn skipped(before: ReleaseState, reason: &str) -> TickOutcome {
        TickOutcome {
            before,
            after: before,
            target: None,
            reason: reason.to_string(),
            restart: None,
        }
    }

    /// Stage 8d (DECISIONS §8): clarify ONE legacy neighbour per tick — the
    /// node [`Self::pick_legacy_target`] chooses — by its `/api/health`, and
    /// record the answer (`None` when it gave none: a backoff for the TTL).
    /// Never fails a tick: any error is a `None` row.
    async fn clarify_legacy_version(&mut self) {
        let known: std::collections::HashSet<u32> = (self.opts.peers.as_ref())()
            .iter()
            .filter_map(|p| p.node.parse::<u32>().ok())
            .collect();
        let nodes: Vec<(u32, Option<String>)> = {
            let cfg = self.state.cfg.read().unwrap();
            cfg.nodes.iter().map(|n| (n.id, n.address.clone())).collect()
        };
        let now_ms = crate::checks::chrono_pseudo::Ts::now().unix_ms();
        let cache = self.state.legacy_version_entries(now_ms);
        let Some((id, addr)) =
            Self::pick_legacy_target(&nodes, self.self_id, &known, &cache, self.legacy_last)
        else {
            return;
        };
        self.legacy_last = Some(id);
        let answer = tokio::time::timeout(
            std::time::Duration::from_secs(HEALTH_CALL_TIMEOUT_SECS),
            self.client.health(&addr),
        )
        .await;
        let version = match answer {
            Ok(Ok(j)) => j.get("version").and_then(|v| v.as_str()).map(|s| s.to_string()),
            _ => None,
        };
        self.state.set_legacy_version(id, version, now_ms);
    }

    /// Stage 8d: the node the next clarification asks — HTTP-dialable (`address`
    /// set; a NAT node with only an `ssh` dial stays «legacy (<0.3.0)»), not
    /// this node, without a fresh `relstat` (`known`), not asked within the
    /// TTL (`cache`, answer or failure alike): the first such id ABOVE `last`
    /// (round-robin), wrapping to the smallest. `None` = nothing to ask.
    pub fn pick_legacy_target(
        nodes: &[(u32, Option<String>)],
        self_id: u32,
        known: &std::collections::HashSet<u32>,
        cache: &std::collections::HashMap<u32, crate::transport::LegacyVersionEntry>,
        last: Option<u32>,
    ) -> Option<(u32, String)> {
        let mut candidates: Vec<(u32, String)> = nodes
            .iter()
            .filter(|(id, _)| *id != self_id && !known.contains(id) && !cache.contains_key(id))
            .filter_map(|(id, addr)| addr.clone().map(|a| (*id, a)))
            .collect();
        candidates.sort_by_key(|(id, _)| *id);
        let from = last.map(|l| candidates.partition_point(|(id, _)| *id <= l)).unwrap_or(0);
        candidates.get(from).or_else(|| candidates.first()).cloned()
    }

    /// [`Self::tick_inner`] plus the release event of its outcome: the
    /// event is written after the whole tick, from the facts (the states
    /// before and after it), never inside the state machine; no `.await`
    /// while the recorder is locked.
    pub async fn tick(&mut self) -> Result<TickOutcome> {
        if self.opts.legacy_probe {
            self.clarify_legacy_version().await;
        }
        let outcome = self.tick_inner().await?;
        let at_ms = crate::checks::chrono_pseudo::Ts::now().unix_ms();
        let mut recorder = self.state.events.lock().unwrap();
        record_tick_events(&mut recorder, &outcome, at_ms);
        Ok(outcome)
    }

    /// One tick, in order: the state file (re-read on every tick), then
    /// by state — `pending` from disk is only self-checked (the marker is
    /// repaired when missing; no machine step, no write, decision (ж)),
    /// `rolling-back` is left alone (decision (в)), everything else gets
    /// the facts and `Tick`. A `Tick` ending in `pending` runs
    /// [`effects_enter_pending`] (it saves the state itself) and the
    /// restart at once (decisions (б)/(д)); any other change is committed,
    /// and only `downloading` goes on to the jitter check and the
    /// download round. A state without a persist dir skips; an unreadable
    /// state file is an error log and a skip, never a write over it.
    pub async fn tick_inner(&mut self) -> Result<TickOutcome> {
        let Some(dir) = self.dir() else {
            return Ok(Self::skipped(ReleaseState::Idle, "нет persist-каталога: тик пропущен"));
        };
        let st = match load_update_state(&dir) {
            Ok(st) => st,
            Err(e) => {
                tracing::error!(
                    error = %format!("{e:#}"),
                    file = %update_state_path(&dir).display(),
                    "update tick: update-state.json unreadable, tick skipped"
                );
                return Ok(Self::skipped(ReleaseState::Idle, ""));
            }
        };
        let before = st.state;
        match st.state {
            ReleaseState::Pending => {
                let restart = self.repair_pending_marker(&dir, &st)?;
                if let Some(action) = restart.as_ref() {
                    self.restart_after_effects(action).await;
                }
                return Ok(TickOutcome {
                    before,
                    after: st.state,
                    target: st.target.clone(),
                    reason: st.reason.clone(),
                    restart,
                });
            }
            ReleaseState::RollingBack => return Ok(Self::outcome(before, &st)),
            _ => {}
        }
        let facts = self.step_facts_now(&dir, &st)?;
        let next = update_step(&st, UpdateEvent::Tick, &facts)?;
        // (б) `staged` → `pending`: the effects save the state themselves
        // in the crash-safe order, so there is no `commit` on this path;
        // the restart follows at once. An effects error leaves the disk as
        // it is — the next tick re-reads it (and repairs a `pending`
        // state without a marker).
        if next.state == ReleaseState::Pending {
            let action = effects_enter_pending(&dir, &next, &self.opts.restart_env)
                .context("update tick: enter pending")?;
            Self::log_changed(&st, &next);
            let outcome = TickOutcome {
                before,
                after: next.state,
                target: next.target.clone(),
                reason: next.reason.clone(),
                restart: Some(action.clone()),
            };
            self.restart_after_effects(&action).await;
            return Ok(outcome);
        }
        Self::commit(&dir, &st, &next)?;
        if next.state != ReleaseState::Downloading {
            return Ok(Self::outcome(before, &next));
        }
        // A (re)entry into `downloading` opens a new series of attempts.
        if before != ReleaseState::Downloading {
            self.attempts_used = 0;
            self.bad_count = 0;
        }
        let target = next
            .target
            .clone()
            .ok_or_else(|| anyhow!("update tick: downloading without a target"))?;
        // The round's inputs are read here (the facts builder took its own
        // copy); the tick's clock is the facts' one.
        let (ann, pubkey, peers) = self.inputs();
        let now = facts.now_secs;
        let Some(ann) = ann.as_ref() else {
            bail!("update tick: downloading without a release announce");
        };
        let manifest = verify_manifest(&ann.payload, &ann.sig, pubkey.as_ref())?;
        let artifact = manifest.platform_artifact()?.clone();
        // (к) Jitter before the FIRST attempt for this target: until it
        // elapses the tick ends here, the state stays `downloading`.
        if self.jitter_target.as_ref() != Some(&target) {
            self.jitter_target = Some(target.clone());
            self.jitter_until = now.saturating_add(jitter_secs(
                self.self_id,
                &target,
                self.opts.jitter_max_secs,
            ));
        }
        if now < self.jitter_until {
            return Ok(TickOutcome {
                before,
                after: next.state,
                target: Some(target),
                reason: format!("джиттер: скачивание через {} с", self.jitter_until - now),
                restart: None,
            });
        }
        // (ж) The sources of this round: everyone else minus the bad ones.
        self.bad_sources.retain(|_, until| *until > now);
        let sources = release_sources(&self.state, &target, &peers, &self.bad_sources, now);
        let next = self
            .download_round(&next, &facts, ann, pubkey.as_ref(), &artifact, sources)
            .await?;
        Ok(Self::outcome(before, &next))
    }

    /// The download round of a tick that ended in `downloading`: the sources
    /// ONE per call, at most [`crate::transport::RELEASE_MAX_SOURCES_PER_ROUND`]
    /// per round, until the first success; every failure is fed to the
    /// machine as `DownloadFailed` with the series counters (и) and the
    /// machine decides — `downloading` goes on with the next source,
    /// anything else ends the round, as does a `Local` failure (our own
    /// disk). Returns the state after the round, saved whenever it changed.
    async fn download_round(
        &mut self,
        current: &UpdateState,
        facts: &StepFacts,
        ann: &ReleaseAnnounce,
        pubkey: Option<&VerifyingKey>,
        artifact: &PlatformArtifact,
        sources: Vec<crate::transport::ReleaseSource>,
    ) -> Result<UpdateState> {
        use crate::transport::FetchFail;

        let dir = self
            .dir()
            .ok_or_else(|| anyhow!("update tick: downloading without a node dir"))?;
        let target = current
            .target
            .clone()
            .ok_or_else(|| anyhow!("update tick: downloading without a target"))?;
        let version = target.to_string();
        let now = facts.now_secs;
        let mut next = current.clone();
        let mut sources_left = sources.len();
        // Stage 11-r1: the node's OWN artifact is not a network source, but
        // it is exactly what the download would have produced. The seed's
        // `publish_local` (stage 10a-1) put the signed bytes at
        // `<dir>/releases/<target>/<file>` BEFORE the announce (DECISIONS
        // §7: the seed has the target at once), so the file goes through the
        // same gate as a fetched one and is staged at once. A missing file is
        // the ordinary way; a present one that fails the gate is NOT a
        // source and is never removed here (it may be a rollback leftover
        // of another payload): warn and ask the neighbours as before.
        let own = release_version_dir(&dir, &version)?.join(&artifact.file);
        if own.is_file() {
            match precheck_install(&dir, &facts.running, ann, pubkey) {
                Ok(_staged) => {
                    tracing::info!(
                        version = %target,
                        path = %own.display(),
                        "release staged from local artifact"
                    );
                    next = update_step(&next, UpdateEvent::DownloadFinished, facts)?;
                    Self::commit(&dir, current, &next)?;
                    return Ok(next);
                }
                Err(e) => tracing::warn!(
                    target = %target,
                    path = %own.display(),
                    error = %format!("{e:#}"),
                    "own release file is not a usable source; asking the neighbours"
                ),
            }
        }
        if sources.is_empty() {
            // Nobody to ask is not an attempt: the machine says «нет источника».
            let reason = format!("никто не имеет {target}");
            tracing::warn!(target = %target, reason = %reason, "release download failed");
            next = update_step(
                &next,
                UpdateEvent::DownloadFailed {
                    reason,
                    sources_left: 0,
                    attempts_used: self.attempts_used,
                    bad_sources: self.bad_count,
                },
                facts,
            )?;
            Self::commit(&dir, current, &next)?;
            return Ok(next);
        }
        for src in sources
            .into_iter()
            .take(crate::transport::RELEASE_MAX_SOURCES_PER_ROUND)
        {
            sources_left = sources_left.saturating_sub(1);
            let source = src.id;
            let fetched = self
                .client
                .fetch_release(&self.state, vec![src], &version, artifact, &dir)
                .await;
            // (reason, source is bad, round stops here)
            let (reason, bad, stop) = match fetched {
                Ok(path) => match precheck_install(&dir, &facts.running, ann, pubkey) {
                    Ok(_staged) => {
                        tracing::info!(
                            version = %target,
                            path = %path.display(),
                            source,
                            "release downloaded and verified"
                        );
                        next = update_step(&next, UpdateEvent::DownloadFinished, facts)?;
                        Self::commit(&dir, current, &next)?;
                        return Ok(next);
                    }
                    Err(e) => {
                        // (л) Not what the manifest promised: never leave it in place.
                        if let Err(rm) = std::fs::remove_file(&path) {
                            tracing::error!(
                                error = %rm,
                                path = %path.display(),
                                "release precheck failed and the file could not be removed"
                            );
                        }
                        (format!("precheck: {e:#}"), true, false)
                    }
                },
                Err(FetchFail::BadSource(e)) => (format!("источник отдал не то: {e}"), true, false),
                Err(FetchFail::Transport(e)) => (format!("transport: {e}"), false, false),
                Err(FetchFail::Local(e)) => (format!("local: {e}"), false, true),
            };
            self.attempts_used += 1;
            if bad {
                self.bad_count += 1;
                self.mark_bad(source, now);
            }
            tracing::warn!(
                source,
                bad,
                reason = %reason,
                sources_left,
                "release download failed"
            );
            next = update_step(
                &next,
                UpdateEvent::DownloadFailed {
                    reason,
                    sources_left,
                    attempts_used: self.attempts_used,
                    bad_sources: self.bad_count,
                },
                facts,
            )?;
            Self::commit(&dir, current, &next)?;
            if stop || next.state != ReleaseState::Downloading {
                break;
            }
        }
        Ok(next)
    }
}

// ---------------------------------------------------------------------------
// Stage 7b-2: `staged` → `pending` in the loop — the effects, the restart
// through an injected runner, and the command channel (`apply` / `unblock`)
// with its answer. The loop task serves commands between ticks: a command
// runs at once, neither waits for a tick nor starts one; the tick keeps its
// schedule (decision (з)).
// ---------------------------------------------------------------------------

/// What the routes (stage 9) tell the loop to do; each is answered with a
/// [`CommandOutcome`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCommand {
    /// `release apply <v>`: a `staged` release is applied now —
    /// `UpdateEvent::ApplyRequested`, then the effects and the restart.
    Apply(semver::Version),
    /// `release unblock <v>`: the version leaves the local deny-list —
    /// `UpdateEvent::Unblock` (idempotent).
    Unblock(semver::Version),
}

/// The loop's answer to an [`UpdateCommand`]: the state after it. Also the
/// JSON body of `POST /api/release/apply` / `unblock` (stage 9-1): `state`
/// kebab-case, versions as strings, `target` / `restart_cmd` may be null.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CommandOutcome {
    /// The state after the command.
    pub state: ReleaseState,
    /// The version being worked on, if any.
    #[serde(with = "version_opt_json")]
    pub target: Option<semver::Version>,
    /// The state's `reason`.
    pub reason: String,
    /// The local deny-list after the command.
    #[serde(with = "version_vec_json")]
    pub blocked: Vec<semver::Version>,
    /// Set only when `current` was switched and the node cannot restart
    /// itself (no `EM_UNIT_NAME`): the restart command for the operator.
    pub restart_cmd: Option<String>,
}

/// Performs the restart of a unit, by name. Production is
/// [`default_restart_runner`]; the tests inject a recording or a failing
/// one, so no test ever runs `systemctl`.
pub type RestartRunner = std::sync::Arc<dyn Fn(String) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> + Send + Sync>;

/// The production runner: `systemctl --user restart <unit>` through
/// [`restart_unit`].
pub fn default_restart_runner() -> RestartRunner {
    let run = move |unit: String| -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> {
        Box::pin(async move { restart_unit(&unit).await })
    };
    std::sync::Arc::new(run)
}

/// The handle the routes hold (through `NodeState::update_commands`, the
/// `update_config` pattern of stage 7a): the sending end of the loop's
/// command channel. Every call waits for the loop's answer; with no loop
/// listening ([`UpdateCommands::closed`], or a task that is gone) it is
/// an `Err`.
#[derive(Clone)]
pub struct UpdateCommands {
    tx: tokio::sync::mpsc::Sender<(UpdateCommand, tokio::sync::oneshot::Sender<Result<CommandOutcome>>)>,
}

impl UpdateCommands {
    /// A handle to nobody: the receiver is dropped at once, so every
    /// call answers `Err` («update loop is not running»).
    pub fn closed() -> Self {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        drop(rx);
        UpdateCommands { tx }
    }

    /// Whether anybody is listening: `true` when no loop was ever started
    /// on this node or its task is gone (stage 9-1: the routes answer 503
    /// at once instead of a send that cannot succeed).
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    /// One command, one answer: a failed send means no loop is listening,
    /// a failed receive means the loop dropped the command (the task
    /// ended before answering).
    async fn send(&self, cmd: UpdateCommand) -> Result<CommandOutcome> {
        let (reply, answer) = tokio::sync::oneshot::channel();
        self.tx
            .send((cmd, reply))
            .await
            .map_err(|_| anyhow!("update loop is not running"))?;
        answer
            .await
            .map_err(|_| anyhow!("update loop dropped the command"))?
    }

    /// `release apply <v>` — [`UpdateCommand::Apply`].
    pub async fn apply(&self, version: semver::Version) -> Result<CommandOutcome> {
        self.send(UpdateCommand::Apply(version)).await
    }

    /// `release unblock <v>` — [`UpdateCommand::Unblock`].
    pub async fn unblock(&self, version: semver::Version) -> Result<CommandOutcome> {
        self.send(UpdateCommand::Unblock(version)).await
    }
}

/// What to do with a restart action right now (decision (д)):
/// `Requested` gives the unit for the runner; `Manual` only logs the
/// operator's command and gives `None`.
fn pending_unit(action: &RestartAction) -> Option<String> {
    match action {
        RestartAction::Requested { unit } => Some(unit.clone()),
        RestartAction::Manual { command } => {
            tracing::warn!(
                command = %command,
                "update loop: рестарт руками — current переключён, ноду перезапускает оператор"
            );
            None
        }
    }
}

/// The answer to a command that ended in `next`; `restart_cmd` is the
/// operator's command when `action` is `Manual`.
fn command_outcome(next: &UpdateState, action: Option<RestartAction>) -> CommandOutcome {
    CommandOutcome {
        state: next.state,
        target: next.target.clone(),
        reason: next.reason.clone(),
        blocked: next.blocked.clone(),
        restart_cmd: if let Some(RestartAction::Manual { command }) = action {
            Some(command)
        } else {
            None
        },
    }
}

impl UpdateLoop {
    /// The facts as of right now: the tick's inputs (announce, key,
    /// peers), the clock, the running version, the candidate, the soak
    /// reset on a target change and [`tick_facts`]. The commands build
    /// their facts the same way. `unit_name_set` comes from the options
    /// (decision (г)), never from the environment.
    fn step_facts_now(&mut self, dir: &Path, st: &UpdateState) -> Result<StepFacts> {
        let (ann, pubkey, peers) = self.inputs();
        let cfg = self.state.update_config();
        let running = running_version()?;
        let candidate = release_candidate(&cfg, ann.as_ref(), pubkey.as_ref(), &running);
        // One soak timer per target: a new target starts the count over —
        // BEFORE the gate observes this tick.
        let target_key = candidate
            .as_ref()
            .map(|c| c.version.clone())
            .or_else(|| st.target.clone());
        if self.soak_target != target_key {
            self.soak = SoakTracker::default();
            self.soak_target = target_key;
        }
        tick_facts(
            dir,
            &cfg,
            st,
            running,
            candidate,
            &peers,
            unix_now(),
            self.opts.restart_env.is_auto(),
            &mut self.soak,
        )
    }

    /// The transition log of `commit` for the paths that save the state
    /// through the effects (decision (б)): `info`, from → to, target.
    fn log_changed(prev: &UpdateState, next: &UpdateState) {
        if prev.state == next.state {
            return;
        }
        tracing::info!(
            from = prev.state.as_str(),
            to = next.state.as_str(),
            target = ?next.target,
            reason = %next.reason,
            "update: state changed"
        );
    }

    /// Decision (ж): the state file says `pending`, so `releases/.pending`
    /// must be there — unless THIS process is the candidate (the gate runs
    /// here). A missing marker is the window between writing the state and
    /// the marker (a crash or a disk error): the idempotent effects run
    /// again and the restart is asked for once more. A marker that cannot
    /// be read is an error log and a skipped tick (`Ok(None)`, nothing
    /// written); an effects error is `Err`, nothing rolled back.
    fn repair_pending_marker(
        &self,
        dir: &Path,
        st: &UpdateState,
    ) -> Result<Option<RestartAction>> {
        let gate_here = match st.pending.as_ref() {
            None => true,
            Some(p) => p.version == running_version()?,
        };
        if gate_here {
            return Ok(None);
        }
        match read_pending_marker(dir) {
            Ok(Some(_)) => Ok(None),
            Ok(None) => {
                tracing::warn!(
                    target = ?st.target,
                    "update tick: pending без маркера .pending — восстанавливаю маркер"
                );
                let action = effects_enter_pending(dir, st, &self.opts.restart_env)
                    .context("update tick: восстановление маркера")?;
                Ok(Some(action))
            }
            Err(e) => {
                tracing::error!(
                    error = %format!("{e:#}"),
                    file = %pending_marker_path(dir).display(),
                    "update tick: releases/.pending unreadable, tick skipped"
                );
                Ok(None)
            }
        }
    }

    /// Run the restart an effects call asked for (decision (д)): `Manual`
    /// is only logged, `Requested` goes through the runner.
    async fn restart_after_effects(&mut self, action: &RestartAction) {
        if let Some(unit) = pending_unit(action) {
            self.run_restart(unit).await;
        }
    }

    /// Restart `unit` through the injected runner. A failed runner is an
    /// error log and nothing more: the node goes on with the marker
    /// written, any later restart launches the candidate; no retry on the
    /// next ticks, no exit (DECISIONS §10).
    pub async fn run_restart(&mut self, unit: String) {
        let run = (self.opts.restart)(unit.clone());
        match run.await {
            Ok(()) => {
                tracing::info!(unit = %unit, "update loop: unit restart requested");
            }
            Err(e) => {
                tracing::error!(
                    error = %format!("{e:#}"),
                    unit = %unit,
                    "update loop: рестарт не удался — работаю дальше с маркером"
                );
            }
        }
    }

    /// Decisions (и)/(к). The state file is read anew; what is refused is
    /// refused BEFORE anything is touched: no persist dir, an unreadable
    /// file, `apply` outside `staged` or for a version that is not the
    /// staged one. `apply` then runs `ApplyRequested` with the facts the
    /// tick would build — the operator's call, so no mode, wave or unit
    /// check — and on `pending` the effects (they save the state
    /// themselves) plus the restart; `blocked` (no `previous`) is
    /// committed and answered. `unblock` runs the idempotent `Unblock` and
    /// commits. The second element is the unit to restart AFTER the reply
    /// went out.
    fn run_command(&mut self, cmd: UpdateCommand) -> Result<(CommandOutcome, Option<String>)> {
        let dir = self
            .dir()
            .ok_or_else(|| anyhow!("нет persist-каталога: release-команда не выполнена"))?;
        let st = load_update_state(&dir)
            .with_context(|| format!("load {}", update_state_path(&dir).display()))?;
        match cmd {
            UpdateCommand::Apply(v) => {
                ensure!(
                    st.state == ReleaseState::Staged,
                    "release apply {v}: нода в состоянии {}, нужен staged",
                    st.state.as_str()
                );
                match st.target.as_ref() {
                    Some(staged) if *staged == v => {}
                    Some(staged) => {
                        bail!("release apply {v}: подготовлена версия {staged}, применяйте её")
                    }
                    None => bail!("release apply {v}: в состоянии staged нет цели"),
                }
                let facts = self.step_facts_now(&dir, &st)?;
                let next = update_step(&st, UpdateEvent::ApplyRequested, &facts)
                    .context("release apply: update_step")?;
                if next.state != ReleaseState::Pending {
                    Self::commit(&dir, &st, &next)?;
                    return Ok((command_outcome(&next, None), None));
                }
                let action = match effects_enter_pending(&dir, &next, &self.opts.restart_env) {
                    Ok(action) => action,
                    Err(e) => {
                        tracing::error!(
                            error = %format!("{e:#}"),
                            target = %v,
                            "release apply: эффекты входа в pending не выполнены"
                        );
                        return Err(e.context(format!("release apply {v}: enter pending")));
                    }
                };
                Self::log_changed(&st, &next);
                let unit = pending_unit(&action);
                Ok((command_outcome(&next, Some(action)), unit))
            }
            UpdateCommand::Unblock(v) => {
                let facts = self.step_facts_now(&dir, &st)?;
                let next = update_step(&st, UpdateEvent::Unblock(v), &facts)
                    .context("release unblock: update_step")?;
                Self::commit(&dir, &st, &next)?;
                Ok((command_outcome(&next, None), None))
            }
        }
    }

    /// Run `cmd` now — not on the next tick and without starting one
    /// (decision (з)); the answer, and the unit to restart after it.
    pub fn command(&mut self, cmd: UpdateCommand) -> (Result<CommandOutcome>, Option<String>) {
        match self.run_command(cmd) {
            Ok((outcome, unit)) => (Ok(outcome), unit),
            Err(e) => (Err(e), None),
        }
    }
}

/// The update loop as a daemon task: the first tick comes after ONE period
/// (not at once — the start has just written the state, the loop reads it
/// fresh), then every `tick_secs`. Between ticks the task serves the
/// command channel (stage 7b-2): a command runs at once, answers through
/// its one-shot reply and only THEN restarts the unit (systemd would kill
/// this process before the reply goes out otherwise); it neither waits
/// for a tick nor starts one, and the tick timer is not moved by it. The
/// sending end is published in `NodeState::update_commands` before the
/// task is spawned. A failed tick is an error log, never the end of the
/// task; between ticks the task holds nothing. After the start, after every
/// tick and after every command the loop publishes own `relstat` into
/// `NodeState` (stage 8a); a command publishes before the restart.
pub fn spawn_update_loop(
    state: std::sync::Arc<crate::transport::NodeState>,
    opts: UpdateLoopOptions,
) -> tokio::task::JoinHandle<()> {
    let period = std::time::Duration::from_secs(opts.tick_secs.max(1));
    let (tx, mut rx) = tokio::sync::mpsc::channel::<
        (UpdateCommand, tokio::sync::oneshot::Sender<Result<CommandOutcome>>),
    >(16);
    state.set_update_commands(UpdateCommands { tx });
    tokio::spawn(async move {
        let mut update = UpdateLoop::new(state, opts);
        update.publish_relstat();
        let timer = tokio::time::sleep(period);
        tokio::pin!(timer);
        loop {
            tokio::select! {
                _ = &mut timer => {
                    timer
                        .as_mut()
                        .reset(tokio::time::Instant::now() + period);
                    if let Err(e) = update.tick().await {
                        tracing::error!(error = %format!("{e:#}"), "update loop: tick failed");
                    }
                    update.publish_relstat();
                }
                cmd = rx.recv() => {
                    let Some((cmd, reply)) = cmd else {
                        break;
                    };
                    let (result, restart) = update.command(cmd);
                    let _ = reply.send(result);
                    update.publish_relstat();
                    if let Some(unit) = restart {
                        update.run_restart(unit).await;
                    }
                }
            }
        }
    })
}

/// Own `relstat` for the gossip snapshot (stage 8a, DECISIONS §8): the
/// version of THIS binary — never the `current` link, which lies between
/// the switch and the restart —, the verified `releases/<v>/` directories
/// (`have`), the policy (`mode`, `wave`) and the state file's `attempt` /
/// `wait_reason`. Reads the disk, so the update loop publishes the result
/// after a tick or a command; `snapshot_msg` only reads it.
pub fn load_own_relstat(dir: &Path, cfg: &UpdateConfig) -> Result<NodeReleaseStatus> {
    Ok(load_own_status(dir, cfg)?.0)
}

/// Own `relstat` and the `update-state.json` snapshot it was built from
/// (stage 8c-1): one disk pass for both, so the update loop publishes them
/// together and the operator surfaces never touch the disk. Same reads and
/// errors as [`load_own_relstat`], which is now a wrapper over this.
pub fn load_own_status(dir: &Path, cfg: &UpdateConfig) -> Result<(NodeReleaseStatus, UpdateState)> {
    let running = running_version()?;
    let have = release_dirs(dir)?;
    let st = load_update_state(dir)?;
    Ok((st.relstat(&running, have, cfg.mode, cfg.wave), st))
}

impl UpdateLoop {
    /// Publish own `relstat` and the `update-state.json` snapshot into
    /// `NodeState` (stage 8a + 8c-1), both from one disk read. No persist
    /// dir → nothing to publish, both fields stay as they were; a read
    /// error is one warning with the path, both previous values stay too.
    pub fn publish_relstat(&self) {
        let Some(dir) = self.dir() else {
            return;
        };
        let cfg = self.state.update_config();
        match load_own_status(&dir, &cfg) {
            Ok((rs, st)) => {
                self.state.set_relstat(rs);
                self.state.set_own_update(st)
            }
            Err(e) => tracing::warn!(
                dir = %dir.display(),
                error = %format!("{e:#}"),
                "update loop: own relstat not published"
            ),
        }
    }
}

/// `latest` for the release report: the version of the one signed manifest
/// the node knows. Parsed exactly like [`release_candidate`] —
/// `verify_manifest` with a baked key, a `format` check without one — but
/// without the `running` comparison, pin or mode: those are policy, not
/// "what is newer". Logs nothing, never panics.
pub fn latest_release_version(
    ann: Option<&ReleaseAnnounce>,
    pubkey: Option<&VerifyingKey>,
) -> Option<semver::Version> {
    let ann = ann?;
    let manifest = match pubkey {
        Some(key) => verify_manifest(&ann.payload, &ann.sig, Some(key)).ok()?,
        None => {
            let m: ReleaseManifest = serde_json::from_str(&ann.payload).ok()?;
            if m.format != MANIFEST_FORMAT {
                return None;
            }
            m
        }
    };
    semver::Version::parse(&manifest.version).ok()
}

/// Own node's block for the report from facts already in memory:
/// `running` / `have` / `mode` / `wave` / `attempt` / `wait_reason` come from
/// the `relstat` built by [`UpdateState::relstat`] (never derived a second
/// time), `state` / `target` / `previous` / `pending` — from the state
/// snapshot. Reads no disk, logs nothing, never panics.
pub fn own_release_block(
    relstat: &NodeReleaseStatus,
    update: &UpdateState,
    latest: Option<&semver::Version>,
    key_id: Option<String>,
) -> ReleaseOwnBlock {
    ReleaseOwnBlock {
        running: relstat.running.clone(),
        latest: latest.cloned(),
        state: update.state,
        target: update.target.clone(),
        previous: update.previous.clone(),
        pending: update.pending.clone(),
        mode: relstat.mode,
        wave: relstat.wave,
        have: relstat.have.clone(),
        attempt: relstat.attempt.clone(),
        wait_reason: relstat.wait_reason.clone(),
        key_id,
    }
}

/// Node table of the report from facts already in memory (stage 8c-1): one
/// row per `nodes` entry, sorted by id — the own row from `own` (absent while
/// the loop has published nothing), a peer's from its `relstat`, a node without
/// one is `legacy` with the clarified `legacy_versions` text when it has any.
/// `behind` = `latest` known and `running` absent or older; `failed` = the last
/// attempt on `latest` rolled back or failed; an id missing from `nodes` — no row.
pub fn build_release_report(
    nodes: &[(u32, String)],
    self_id: u32,
    own: Option<&ReleaseOwnBlock>,
    peers: &[PeerRelstat],
    latest: Option<&semver::Version>,
    legacy_versions: &std::collections::HashMap<u32, String>,
) -> ReleaseStatusReport {
    let is_behind = |running: Option<&semver::Version>| match latest {
        Some(latest) => running.map(|r| r < latest).unwrap_or(true),
        None => false,
    };
    let is_failed = |attempt: Option<&NodeAttempt>| match (attempt, latest) {
        (Some(a), Some(latest)) => {
            a.version == *latest
                && matches!(a.outcome, AttemptOutcome::RolledBack | AttemptOutcome::Failed)
        }
        _ => false,
    };
    // A node with a relstat (own or a peer): exact version, everything known.
    let full = |id: u32,
                name: &str,
                is_self: bool,
                running: &semver::Version,
                have: &[semver::Version],
                mode: UpdateMode,
                wave: u32,
                attempt: Option<NodeAttempt>,
                wait_reason: Option<String>| {
        let failed = is_failed(attempt.as_ref());
        ReleaseNodeRow {
            id,
            name: name.to_string(),
            is_self,
            running: Some(running.clone()),
            legacy: false,
            version: running.to_string(),
            have: have.to_vec(),
            mode: Some(mode),
            wave: Some(wave),
            attempt,
            wait_reason,
            behind: is_behind(Some(running)),
            failed,
        }
    };
    let mut ordered: Vec<(u32, &str)> = nodes
        .iter()
        .map(|(id, name)| (*id, name.as_str()))
        .collect();
    ordered.sort_by_key(|(id, _)| *id);
    let mut rows: Vec<ReleaseNodeRow> = Vec::with_capacity(ordered.len());
    for (id, name) in ordered {
        let row = if id == self_id {
            let Some(own) = own else { continue };
            full(
                id,
                name,
                true,
                &own.running,
                &own.have,
                own.mode,
                own.wave,
                own.attempt.clone(),
                own.wait_reason.clone(),
            )
        } else if let Some(p) = peers.iter().find(|p| p.node == id.to_string()) {
            full(
                id,
                name,
                false,
                &p.running,
                &p.have,
                p.mode,
                p.wave,
                p.attempt.clone(),
                p.wait_reason.clone(),
            )
        } else {
            // No relstat from this node: a legacy binary (< 0.3.0).
            let clarified = legacy_versions
                .get(&id)
                .and_then(|s| semver::Version::parse(s).ok());
            ReleaseNodeRow {
                id,
                name: name.to_string(),
                is_self: false,
                running: clarified.clone(),
                legacy: true,
                version: match &clarified {
                    Some(v) => format!("{v} (legacy)"),
                    None => "legacy (<0.3.0)".to_string(),
                },
                have: Vec::new(),
                mode: None,
                wave: None,
                attempt: None,
                wait_reason: None,
                behind: is_behind(clarified.as_ref()),
                failed: is_failed(None),
            }
        };
        rows.push(row);
    }
    ReleaseStatusReport {
        latest: latest.cloned(),
        own: own.cloned(),
        behind_count: rows.iter().filter(|r| r.behind).count(),
        failed_count: rows.iter().filter(|r| r.failed).count(),
        nodes: rows,
    }
}

/// Read the full report from `NodeState` (stage 8c-1): the config's nodes,
/// own `relstat` + `update-state.json` snapshot (published by the update
/// loop), the announce and pubkey the loop works from, and the fresh
/// neighbours' `relstat`. No disk access; every lock is taken and dropped in
/// its own statement, so no two guards ever overlap.
pub fn release_report(
    state: &crate::transport::NodeState,
    now_ms: u64,
    legacy_versions: &std::collections::HashMap<u32, String>,
) -> ReleaseStatusReport {
    let (self_id, nodes) = {
        let cfg = state.cfg.read().unwrap();
        (
            cfg.self_id,
            cfg.nodes
                .iter()
                .map(|n| (n.id, n.name.clone()))
                .collect::<Vec<_>>(),
        )
    };
    let relstat = state.relstat();
    let upd = state.own_update().unwrap_or_else(|| UpdateState::new(0));
    let ann = state.release.read().unwrap().clone();
    let pubkey = *state.release_pubkey.read().unwrap();
    let latest = latest_release_version(ann.as_ref(), pubkey.as_ref());
    let key_id = pubkey.as_ref().map(crate::release::key_id);
    let own = relstat.map(|rs| own_release_block(&rs, &upd, latest.as_ref(), key_id));
    let peers = state.peer_relstats(now_ms);
    build_release_report(&nodes, self_id, own.as_ref(), &peers, latest.as_ref(), legacy_versions)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest() -> ReleaseManifest {
        ReleaseManifest {
            format: MANIFEST_FORMAT,
            version: "0.3.0".into(),
            released_at: "2026-11-28T02:10:00Z".into(),
            key_id: "deadbeef".into(),
            artifacts: vec![
                PlatformArtifact {
                    target: "x86_64-unknown-linux-musl".into(),
                    file: "echoeye".into(),
                    size: 7_340_032,
                    sha256: "ab".repeat(32),
                    min_runner: "0.3.0".into(),
                },
                PlatformArtifact {
                    target: "aarch64-unknown-linux-musl".into(),
                    file: "echoeye".into(),
                    size: 7_000_000,
                    sha256: "cd".repeat(32),
                    min_runner: "0.3.0".into(),
                },
            ],
        }
    }

    fn test_signing_key() -> SigningKey {
        SigningKey::generate(&mut rand::rngs::OsRng)
    }

    /// `sample_manifest()` with `key_id` set to the signing key's, signed with it.
    fn signed_sample(key: &SigningKey) -> ReleaseAnnounce {
        let mut m = sample_manifest();
        m.key_id = key_id(&key.verifying_key());
        sign_manifest(&m, key).unwrap()
    }

    #[test]
    fn release_manifest_payload_is_canonical_json_without_sig() {
        let m = sample_manifest();
        let payload = m.to_payload().unwrap();
        assert!(payload.starts_with(
            "{\"format\":1,\"version\":\"0.3.0\",\"released_at\":\"2026-11-28T02:10:00Z\",\
             \"key_id\":\"deadbeef\",\"artifacts\":[{\"target\":\"x86_64-unknown-linux-musl\",\
             \"file\":\"echoeye\",\"size\":7340032,"
        ));
        assert!(!payload.contains("\"sig\""));
        let back: ReleaseManifest = serde_json::from_str(&payload).unwrap();
        assert_eq!(back, m);
    }

    #[test]
    fn release_manifest_ignores_unknown_fields() {
        // No deny_unknown_fields: a payload from a newer publisher must parse.
        let mut payload = sample_manifest().to_payload().unwrap();
        payload.insert_str(1, "\"future_field\":true,");
        let m: ReleaseManifest = serde_json::from_str(&payload).unwrap();
        assert_eq!(m, sample_manifest());
    }

    #[test]
    fn release_manifest_requires_v1_fields() {
        let payload = sample_manifest().to_payload().unwrap();
        let broken = payload.replace("\"key_id\":\"deadbeef\",", "");
        assert!(serde_json::from_str::<ReleaseManifest>(&broken).is_err());
        let broken = payload.replace("\"min_runner\":\"0.3.0\"", "\"min_runner\":3");
        assert!(serde_json::from_str::<ReleaseManifest>(&broken).is_err());
    }

    #[test]
    fn release_key_id_is_first_4_pubkey_bytes() {
        let sk = test_signing_key();
        let full = hex::encode(sk.verifying_key().to_bytes());
        let id = key_id(&sk.verifying_key());
        assert_eq!(id.len(), 8);
        assert_eq!(id, full[..8]);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }

    #[test]
    fn release_announce_roundtrips_as_payload_sig() {
        let ann = ReleaseAnnounce {
            payload: "{\"format\":1}".into(),
            sig: "ab".repeat(64),
        };
        let json = serde_json::to_string(&ann).unwrap();
        assert!(json.starts_with("{\"payload\":"));
        let back: ReleaseAnnounce = serde_json::from_str(&json).unwrap();
        assert_eq!(back, ann);
    }

    #[test]
    fn release_parse_pubkey_accepts_hex_rejects_garbage() {
        let sk = test_signing_key();
        let good = hex::encode(sk.verifying_key().to_bytes());
        assert_eq!(hex::encode(parse_pubkey(&good).unwrap().to_bytes()), good);
        // Whitespace and uppercase are tolerated on the input form only.
        assert_eq!(
            hex::encode(parse_pubkey(&format!("  {}\n", good)).unwrap().to_bytes()),
            good
        );
        assert_eq!(
            hex::encode(parse_pubkey(&good.to_uppercase()).unwrap().to_bytes()),
            good
        );
        let too_long = format!("{}0", good);
        for bad in ["", "zz", "00", &good[..62], too_long.as_str()] {
            assert!(parse_pubkey(bad).is_err(), "must reject {bad:?}");
        }
    }

    #[test]
    fn release_sign_then_verify_ok() {
        let sk = test_signing_key();
        let mut m = sample_manifest();
        m.key_id = key_id(&sk.verifying_key());
        let ann = sign_manifest(&m, &sk).unwrap();
        let vk = sk.verifying_key();
        assert_eq!(ann.sig.len(), SIG_HEX_LEN);
        assert!(ann
            .sig
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        // The envelope carries the one canonical serialisation, nothing else.
        assert_eq!(ann.payload, m.to_payload().unwrap());
        let got = verify_manifest(&ann.payload, &ann.sig, Some(&vk)).unwrap();
        assert_eq!(got, m);
    }

    #[test]
    fn release_verify_rejects_any_tampered_payload_byte() {
        let sk = test_signing_key();
        let ann = signed_sample(&sk);
        let vk = sk.verifying_key();
        let bytes = ann.payload.as_bytes();
        for i in 0..bytes.len() {
            let mut bad = bytes.to_vec();
            bad[i] ^= 0x01; // ASCII stays ASCII, so it is still valid UTF-8
            let bad = String::from_utf8(bad).unwrap();
            let err = verify_manifest(&bad, &ann.sig, Some(&vk))
                .unwrap_err()
                .to_string();
            assert!(err.contains("signature invalid"), "byte {i} ({bad:?})");
        }
    }

    #[test]
    fn release_verify_rejects_any_tampered_sig_char() {
        let sk = test_signing_key();
        let ann = signed_sample(&sk);
        let vk = sk.verifying_key();
        for i in 0..ann.sig.len() {
            let mut bad = ann.sig.clone();
            let repl = if bad.as_bytes()[i] == b'0' { "1" } else { "0" };
            bad.replace_range(i..=i, repl);
            let err = verify_manifest(&ann.payload, &bad, Some(&vk))
                .unwrap_err()
                .to_string();
            assert!(err.contains("signature invalid"), "sig char {i}");
        }
    }

    #[test]
    fn release_verify_rejects_foreign_key() {
        let sk = test_signing_key();
        let other = test_signing_key();
        let ann = signed_sample(&sk);
        assert!(verify_manifest(&ann.payload, &ann.sig, Some(&other.verifying_key())).is_err());
        let ann_other = signed_sample(&other);
        assert!(verify_manifest(&ann_other.payload, &ann_other.sig, Some(&sk.verifying_key()))
            .is_err());
    }

    #[test]
    fn release_verify_without_key_always_fails() {
        let sk = test_signing_key();
        let ann = signed_sample(&sk);
        let err = verify_manifest(&ann.payload, &ann.sig, None)
            .unwrap_err()
            .to_string();
        assert_eq!(err, "no release key");
        assert!(verify_manifest("{}", "00", None).is_err());
        // Nothing in a test build matches a random key either way.
        assert!(verify_with_baked_key(&ann.payload, &ann.sig).is_err());
    }

    #[test]
    fn release_verify_rejects_malformed_sig() {
        let sk = test_signing_key();
        let ann = signed_sample(&sk);
        let vk = sk.verifying_key();
        let odd = "0".repeat(127);
        let long = "0".repeat(129);
        let zero = "0".repeat(128);
        for bad in ["", "zz", "ab", "00", odd.as_str(), long.as_str(), zero.as_str()] {
            assert!(verify_manifest(&ann.payload, bad, Some(&vk)).is_err(), "must reject {bad:?}");
        }
        let err = verify_manifest(&ann.payload, "zz", Some(&vk))
            .unwrap_err()
            .to_string();
        assert!(err.contains("not hex"));
    }

    #[test]
    fn release_verify_rejects_signed_garbage_payload() {
        let sk = test_signing_key();
        let vk = sk.verifying_key();
        // Correctly signed, but not a manifest at all.
        let sig = sign_payload("not json", &sk);
        assert!(verify_manifest("not json", &sig, Some(&vk)).is_err());
        // Correctly signed JSON of the wrong shape.
        let sig = sign_payload("{\"format\":1}", &sk);
        assert!(verify_manifest("{\"format\":1}", &sig, Some(&vk)).is_err());
        // Correctly signed manifest from another schema version.
        let mut m = sample_manifest();
        m.format = MANIFEST_FORMAT + 1;
        m.key_id = key_id(&vk);
        let payload = m.to_payload().unwrap();
        let sig = sign_payload(&payload, &sk);
        let err = verify_manifest(&payload, &sig, Some(&vk))
            .unwrap_err()
            .to_string();
        assert_eq!(err, "unknown format 2");
    }

    #[test]
    fn release_verify_rejects_other_signing_domain() {
        let sk = test_signing_key();
        let vk = sk.verifying_key();
        let ann = signed_sample(&sk);
        // Signed without the domain prefix.
        let no_prefix = hex::encode(sk.sign(ann.payload.as_bytes()).to_bytes());
        assert!(verify_manifest(&ann.payload, &no_prefix, Some(&vk)).is_err());
        // Signed under another domain version.
        let msg = [b"echoeye-release-v2\n".as_slice(), ann.payload.as_bytes()].concat();
        let v2 = hex::encode(sk.sign(&msg).to_bytes());
        assert!(verify_manifest(&ann.payload, &v2, Some(&vk)).is_err());
    }

    #[test]
    fn release_sign_rejects_key_id_mismatch_and_unknown_format() {
        let sk = test_signing_key();
        let real = key_id(&sk.verifying_key());
        let mut m = sample_manifest();
        m.key_id = if real == "00000000" { "11111111".into() } else { "00000000".into() };
        assert!(sign_manifest(&m, &sk).is_err());
        m.key_id = real;
        m.format = MANIFEST_FORMAT + 1;
        assert!(sign_manifest(&m, &sk).is_err());
    }

    #[test]
    fn release_verify_uses_raw_bytes_not_reserialisation() {
        // Conductor's note 4: a payload signed by an "old" publisher must keep
        // verifying for a "new" reader whose struct grew a defaulted field, and
        // the re-serialised form must NOT pass under the old signature.
        let sk = test_signing_key();
        let vk = sk.verifying_key();
        let old = signed_sample(&sk);

        #[allow(dead_code)]
        #[derive(Debug, Serialize, Deserialize)]
        struct ManifestNext {
            format: u32,
            version: String,
            released_at: String,
            key_id: String,
            artifacts: Vec<PlatformArtifact>,
            #[serde(default)]
            extra: String,
        }

        // Old payload as received: signature ok and parses with the default.
        verify_payload(&old.payload, &old.sig, Some(&vk)).unwrap();
        let next: ManifestNext = serde_json::from_str(&old.payload).unwrap();
        assert_eq!(next.extra, "");
        assert!(verify_manifest(&old.payload, &old.sig, Some(&vk)).is_ok());

        // Re-serialising with the new field changes the bytes; the old
        // signature must not verify — hence verify never re-serialises.
        let reserialised = serde_json::to_string(&next).unwrap();
        assert_ne!(reserialised, old.payload);
        assert!(reserialised.contains("\"extra\":\"\""));
        assert!(verify_manifest(&reserialised, &old.sig, Some(&vk)).is_err());
    }

    #[test]
    fn release_baked_key_matches_compile_time_env() {
        let baked = release_pubkey().unwrap();
        match RELEASE_PUBKEY_HEX {
            None => assert!(baked.is_none()),
            Some(hex_key) => {
                let vk = baked.expect("release_pubkey mirrors RELEASE_PUBKEY_HEX");
                assert_eq!(hex::encode(vk.to_bytes()), hex_key.trim().to_ascii_lowercase());
            }
        }
    }

    // ---------- stage 3: merge + release.json cache ----------

    /// `sample_manifest()` with `key_id` of `key` and the given version,
    /// signed with `key`.
    fn signed_with_version(key: &SigningKey, version: &str) -> ReleaseAnnounce {
        let mut m = sample_manifest();
        m.key_id = key_id(&key.verifying_key());
        m.version = version.into();
        sign_manifest(&m, key).unwrap()
    }

    #[test]
    fn release_merge_none_local_replaces() {
        let key = test_signing_key();
        let ann = signed_sample(&key);
        assert_eq!(
            merge_release(None, &ann, Some(&key.verifying_key())),
            ReleaseMerge::Replace
        );
        // ... but never without a key: fail-closed even with no local state
        assert!(matches!(merge_release(None, &ann, None), ReleaseMerge::Reject(_)));
    }

    #[test]
    fn release_merge_strictly_forward_by_semver() {
        let key = test_signing_key();
        let pubkey = key.verifying_key();
        let v030 = signed_with_version(&key, "0.3.0");
        let v031 = signed_with_version(&key, "0.3.1");
        assert_eq!(merge_release(Some(&v030), &v031, Some(&pubkey)), ReleaseMerge::Replace);
        assert_eq!(merge_release(Some(&v031), &v030, Some(&pubkey)), ReleaseMerge::Lower);
        // identical announce re-delivered by gossip: no-op
        assert_eq!(merge_release(Some(&v030), &v030, Some(&pubkey)), ReleaseMerge::Same);
    }

    #[test]
    fn release_merge_same_version_other_payload_keeps_local() {
        let key = test_signing_key();
        let pubkey = key.verifying_key();
        let a = signed_with_version(&key, "0.3.0");
        // Same version, other content (size bump), re-signed with the same key.
        let mut m = sample_manifest();
        m.key_id = key_id(&pubkey);
        m.artifacts[0].size += 1;
        let b = sign_manifest(&m, &key).unwrap();
        assert_ne!(a.payload, b.payload);
        assert_eq!(
            merge_release(Some(&a), &b, Some(&pubkey)),
            ReleaseMerge::SameVersionOtherPayload
        );
    }

    #[test]
    fn release_merge_rejects_untrusted_and_malformed() {
        let key = test_signing_key();
        let pubkey = key.verifying_key();
        let good = signed_sample(&key);

        // bad signature
        let mut bad_sig = good.clone();
        bad_sig.sig = "00".repeat(64);
        assert!(matches!(merge_release(None, &bad_sig, Some(&pubkey)), ReleaseMerge::Reject(_)));

        // signed by a foreign key — even with a HIGHER version: verify first
        let foreign = signed_with_version(&test_signing_key(), "9.9.9");
        assert!(matches!(merge_release(Some(&good), &foreign, Some(&pubkey)), ReleaseMerge::Reject(_)));

        // no key at all (dev build): fail-closed
        assert!(matches!(merge_release(None, &good, None), ReleaseMerge::Reject(_)));

        // version is not semver
        let not_semver = signed_with_version(&key, "not-semver");
        assert!(matches!(
            merge_release(None, &not_semver, Some(&pubkey)),
            ReleaseMerge::Reject(r) if r.contains("not semver")
        ));

        // signed garbage instead of a manifest
        let garbage = ReleaseAnnounce {
            payload: "this is not json".into(),
            sig: sign_payload("this is not json", &key),
        };
        assert!(matches!(merge_release(None, &garbage, Some(&pubkey)), ReleaseMerge::Reject(_)));

        // unknown format (sign_manifest refuses it on purpose: sign directly)
        let mut m = sample_manifest();
        m.key_id = key_id(&pubkey);
        m.format = 2;
        let payload = m.to_payload().unwrap();
        let fmt2 = ReleaseAnnounce { sig: sign_payload(&payload, &key), payload };
        assert!(matches!(merge_release(None, &fmt2, Some(&pubkey)), ReleaseMerge::Reject(_)));

        // local payload not parsable (impossible via the public API): a
        // VERIFIED incoming wins
        let junk_local = ReleaseAnnounce { payload: "junk".into(), sig: String::new() };
        assert_eq!(merge_release(Some(&junk_local), &good, Some(&pubkey)), ReleaseMerge::Replace);
    }

    #[test]
    fn release_cache_roundtrip_reverifies_on_load() {
        let key = test_signing_key();
        let pubkey = key.verifying_key();
        let ann = signed_sample(&key);
        let dir = std::env::temp_dir().join(format!("em-release-cache-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let _ = std::fs::remove_file(dir.join(RELEASE_CACHE_FILENAME));

        // missing file = fresh node
        assert!(load_release_cache(&dir, Some(&pubkey)).is_none());

        save_release_cache(&dir, &ann).unwrap();
        assert!(dir.join(RELEASE_CACHE_FILENAME).is_file());
        assert!(
            !dir.join(format!("{RELEASE_CACHE_FILENAME}.tmp")).exists(),
            "tmp renamed away"
        );
        assert_eq!(load_release_cache(&dir, Some(&pubkey)).as_ref(), Some(&ann));

        // On disk it is the envelope (payload stays a string), not a manifest.
        let raw: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join(RELEASE_CACHE_FILENAME)).unwrap())
                .unwrap();
        assert_eq!(raw["payload"], ann.payload);
        assert_eq!(raw["sig"], ann.sig);

        // Same valid file, but no key (dev build) / a foreign key: refused.
        assert!(load_release_cache(&dir, None).is_none());
        assert!(load_release_cache(&dir, Some(&test_signing_key().verifying_key())).is_none());

        // Tampered payload on disk: refused.
        let mut tampered = ann.clone();
        tampered.payload = tampered.payload.replace("7340032", "7340033");
        assert_ne!(tampered.payload, ann.payload);
        save_release_cache(&dir, &tampered).unwrap();
        assert!(load_release_cache(&dir, Some(&pubkey)).is_none());

        // Not an envelope at all: refused.
        std::fs::write(dir.join(RELEASE_CACHE_FILENAME), "{\"foo\": 1}").unwrap();
        assert!(load_release_cache(&dir, Some(&pubkey)).is_none());

        // Save into a missing dir: Err, not a panic.
        assert!(save_release_cache(&dir.join("nope"), &ann).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn release_baked_pubkey_or_none_mirrors_env() {
        assert_eq!(baked_pubkey_or_none().is_some(), RELEASE_PUBKEY_HEX.is_some());
    }

    // ---------- stage 4: storage paths, target, PartWriter, free space ----------

    #[test]
    fn platform_artifact_matches_this_target_only() {
        let mut m = sample_manifest();
        m.artifacts = vec![PlatformArtifact {
            target: current_target(),
            file: "echoeye".into(),
            size: 10,
            sha256: "ab".repeat(32),
            min_runner: "0.3.0".into(),
        }];
        assert_eq!(m.platform_artifact().unwrap().target, current_target());

        // The other platform only -> Err naming our target.
        m.artifacts[0].target = "sparc-unknown-linux-gnu".into();
        let err = m.platform_artifact().unwrap_err().to_string();
        assert!(err.contains("no artifact for"), "{err}");
        assert!(err.contains(&current_target()), "{err}");

        // The triple has the documented shape on this build.
        let t = current_target();
        assert!(t.starts_with(std::env::consts::ARCH), "{t}");
        assert!(t.contains("-unknown-"), "{t}");
        if cfg!(target_os = "linux") {
            let prefix = format!("{}-unknown-linux-", std::env::consts::ARCH);
            assert!(t.starts_with(&prefix), "{t}");
        }
    }

    #[test]
    fn release_version_dir_accepts_only_strict_semver() {
        let dir = Path::new("/nonexistent-node-dir");
        assert_eq!(
            release_version_dir(dir, "0.3.0").unwrap(),
            dir.join("releases").join("0.3.0")
        );
        // Prerelease / build are still strict semver (no separators).
        release_version_dir(dir, "0.3.0-beta.1+build.5").unwrap();
        for bad in ["../x", "a/b", "v0.3.0", "", "..", "0.3.0/../..", "0..3", "0.3.0 "] {
            let err = release_version_dir(dir, bad).unwrap_err().to_string();
            assert!(err.contains("bad release version"), "{bad:?}: {err}");
        }
    }

    #[test]
    fn release_file_name_prefers_local_manifest_of_that_version() {
        let m = sample_manifest();
        assert_eq!(release_file_name(Some(&m), "0.3.0"), "echoeye");
        // Another version, no manifest, or an empty artifact list -> default.
        assert_eq!(release_file_name(Some(&m), "0.4.0"), RELEASE_BIN_DEFAULT);
        assert_eq!(release_file_name(None, "0.3.0"), RELEASE_BIN_DEFAULT);
        let mut empty = sample_manifest();
        empty.artifacts.clear();
        assert_eq!(release_file_name(Some(&empty), "0.3.0"), RELEASE_BIN_DEFAULT);
        let mut named = sample_manifest();
        named.artifacts[0].file = "echoeye-custom".into();
        assert_eq!(release_file_name(Some(&named), "0.3.0"), "echoeye-custom");
    }

    #[tokio::test]
    async fn part_writer_enforces_size_and_hash_and_cleans_up() {
        let dir = std::env::temp_dir().join(format!("em-release-part-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Parent directories do not exist yet: create() makes them.
        let part = dir.join("releases").join("0.3.0").join("echoeye.part");
        let body: Vec<u8> = (0..100_000u32).map(|i| (i % 256) as u8).collect();
        let good = hex::encode(Sha256::digest(&body));
        let size = body.len() as u64;

        // (a) exact size + right hash -> finish Ok, file on disk with the bytes
        let mut w = PartWriter::create(&part, size, &good).await.unwrap();
        for chunk in body.chunks(7_777) {
            w.push(chunk).await.unwrap();
        }
        w.finish().await.unwrap();
        assert_eq!(std::fs::read(&part).unwrap(), body);
        std::fs::remove_file(&part).unwrap();

        // (b) one byte too many -> Err "exceeds", .part removed on drop
        let err = {
            let mut w = PartWriter::create(&part, size, &good).await.unwrap();
            w.push(&body).await.unwrap();
            w.push(b"x").await.unwrap_err().to_string()
        };
        assert!(err.contains("exceeds"), "{err}");
        assert!(!part.exists(), ".part removed on overflow");

        // (c) fewer bytes than promised -> Err "short body", .part removed
        let err = {
            let mut w = PartWriter::create(&part, size, &good).await.unwrap();
            w.push(&body[..body.len() - 1]).await.unwrap();
            w.finish().await.unwrap_err().to_string()
        };
        assert!(err.contains("short body"), "{err}");
        assert!(!part.exists(), ".part removed on short body");

        // (d) size right, hash wrong -> Err "sha256 mismatch", .part removed
        let err = {
            let mut w = PartWriter::create(&part, size, &"00".repeat(32)).await.unwrap();
            w.push(&body).await.unwrap();
            w.finish().await.unwrap_err().to_string()
        };
        assert!(err.contains("sha256 mismatch"), "{err}");
        assert!(!part.exists(), ".part removed on hash mismatch");

        // (e) created, nothing written, dropped without finish -> removed
        {
            let _w = PartWriter::create(&part, size, &good).await.unwrap();
            assert!(part.is_file());
        }
        assert!(!part.exists(), ".part removed by Drop");

        // Upper-case expected hash is accepted (stored lower-cased).
        let mut w = PartWriter::create(&part, size, &good.to_uppercase()).await.unwrap();
        w.push(&body).await.unwrap();
        w.finish().await.unwrap();
        assert!(part.is_file());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ensure_free_space_refuses_only_what_the_disk_lacks() {
        let dir = std::env::temp_dir().join(format!("em-release-space-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        ensure_free_space(&dir, 0).unwrap();
        ensure_free_space(&dir, 1).unwrap();
        let err = ensure_free_space(&dir, u64::MAX / 4).unwrap_err().to_string();
        assert!(err.contains("not enough free space"), "{err}");
        assert!(err.contains("have ") && err.contains("need "), "{err}");
        // Missing dir: Err (statvfs), never a panic.
        assert!(ensure_free_space(&dir.join("nope"), 1).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---------- stage 5: current/previous links, precheck, prune ----------

    /// `dir/releases/<v>/echoeye` with the given body, mode 0755 — what
    /// `fetch_release_bin` leaves behind. Returns (version, size, sha256 hex).
    fn staged_file(dir: &Path, v: &str, body: &[u8]) -> (semver::Version, u64, String) {
        let file = dir.join(RELEASES_DIRNAME).join(v).join(RELEASE_BIN_DEFAULT);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, body).unwrap();
        std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        (
            semver::Version::parse(v).unwrap(),
            body.len() as u64,
            hex::encode(Sha256::digest(body)),
        )
    }

    /// One artifact for THIS target, file `echoeye`, with the given size /
    /// hash / min_runner. `key_id` is filled in by [`signed_manifest`].
    fn manifest_for(v: &str, size: u64, sha256: &str, min_runner: &str) -> ReleaseManifest {
        ReleaseManifest {
            format: MANIFEST_FORMAT,
            version: v.into(),
            released_at: "2026-11-28T02:10:00Z".into(),
            key_id: String::new(),
            artifacts: vec![PlatformArtifact {
                target: current_target(),
                file: RELEASE_BIN_DEFAULT.into(),
                size,
                sha256: sha256.into(),
                min_runner: min_runner.into(),
            }],
        }
    }

    /// `m` with `key_id` set to the key's, signed with that key: the
    /// manifest exactly as signed, and its envelope.
    fn signed_manifest(
        m: &ReleaseManifest,
        key: &SigningKey,
    ) -> (ReleaseManifest, ReleaseAnnounce) {
        let mut m = m.clone();
        m.key_id = key_id(&key.verifying_key());
        let ann = sign_manifest(&m, key).unwrap();
        (m, ann)
    }

    fn release_test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("em-release-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Target of `releases/<link>` (the link must exist).
    fn link_target(dir: &Path, link: &str) -> PathBuf {
        std::fs::read_link(dir.join(RELEASES_DIRNAME).join(link)).unwrap()
    }

    #[test]
    fn linked_version_reads_current_and_previous_or_none() {
        let dir = release_test_dir("linked");

        // No links: neither without releases/, nor with an empty one.
        assert!(current_version(&dir).unwrap().is_none());
        assert!(previous_version(&dir).unwrap().is_none());
        std::fs::create_dir_all(dir.join(RELEASES_DIRNAME)).unwrap();
        assert!(current_version(&dir).unwrap().is_none());

        // An install makes the link: relative target = version dir name.
        let (v030, _, _) = staged_file(&dir, "0.3.0", b"bin");
        switch_current(&dir, &v030).unwrap();
        assert_eq!(current_version(&dir).unwrap(), Some(v030.clone()));
        assert!(previous_version(&dir).unwrap().is_none());
        assert_eq!(link_target(&dir, RELEASE_CURRENT_LINK), PathBuf::from("0.3.0"));

        // An absolute target (what the launcher's `ln -sfn "$(readlink -f ..)"`
        // writes) reads as the same version.
        let cur = dir.join(RELEASES_DIRNAME).join(RELEASE_CURRENT_LINK);
        std::fs::remove_file(&cur).unwrap();
        std::os::unix::fs::symlink(dir.join(RELEASES_DIRNAME).join("0.3.0"), &cur).unwrap();
        assert_eq!(current_version(&dir).unwrap(), Some(v030.clone()));

        // A link to a version that is not on disk is an error, not None.
        std::fs::remove_file(&cur).unwrap();
        std::os::unix::fs::symlink("9.9.9", &cur).unwrap();
        let err = current_version(&dir).unwrap_err().to_string();
        assert!(err.contains("dangling") && err.contains("9.9.9"), "{err}");

        // So is a link whose target is not a version at all.
        std::os::unix::fs::symlink(
            "not-a-version",
            dir.join(RELEASES_DIRNAME).join(RELEASE_PREVIOUS_LINK),
        )
        .unwrap();
        let err = previous_version(&dir).unwrap_err().to_string();
        assert!(err.contains("not a version"), "{err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn switch_current_is_idempotent_and_keeps_previous() {
        let dir = release_test_dir("switch");
        let (v030, _, _) = staged_file(&dir, "0.3.0", b"0.3.0");
        let (v031, _, _) = staged_file(&dir, "0.3.1", b"0.3.1");

        // First install: current -> 0.3.0, nothing to roll back to yet.
        switch_current(&dir, &v030).unwrap();
        assert_eq!(current_version(&dir).unwrap(), Some(v030.clone()));
        assert!(previous_version(&dir).unwrap().is_none());

        // Same version again: a no-op — previous is NOT pointed at itself.
        switch_current(&dir, &v030).unwrap();
        assert_eq!(current_version(&dir).unwrap(), Some(v030.clone()));
        assert!(previous_version(&dir).unwrap().is_none());

        // Newer release: previous <- former current, current <- new.
        switch_current(&dir, &v031).unwrap();
        assert_eq!(current_version(&dir).unwrap(), Some(v031.clone()));
        assert_eq!(previous_version(&dir).unwrap(), Some(v030.clone()));
        assert_eq!(link_target(&dir, RELEASE_CURRENT_LINK), PathBuf::from("0.3.1"));
        assert_eq!(link_target(&dir, RELEASE_PREVIOUS_LINK), PathBuf::from("0.3.0"));

        // The swap leaves no temporary link behind.
        let leftovers: Vec<String> = std::fs::read_dir(dir.join(RELEASES_DIRNAME))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains("tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");

        // Rollback is the same call with the previous version: links swap.
        switch_current(&dir, &v030).unwrap();
        assert_eq!(current_version(&dir).unwrap(), Some(v030.clone()));
        assert_eq!(previous_version(&dir).unwrap(), Some(v031.clone()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn switch_current_refuses_missing_release_and_leaves_links_alone() {
        let dir = release_test_dir("switch-missing");
        let (v030, _, _) = staged_file(&dir, "0.3.0", b"0.3.0");
        let (v031, _, _) = staged_file(&dir, "0.3.1", b"0.3.1");
        switch_current(&dir, &v030).unwrap();
        switch_current(&dir, &v031).unwrap();

        // Not on disk: Err naming the release, links exactly as they were.
        let v040 = semver::Version::parse("0.4.0").unwrap();
        let err = switch_current(&dir, &v040).unwrap_err().to_string();
        assert!(err.contains("not on disk") && err.contains("0.4.0"), "{err}");
        assert_eq!(current_version(&dir).unwrap(), Some(v031.clone()));
        assert_eq!(previous_version(&dir).unwrap(), Some(v030.clone()));
        assert_eq!(link_target(&dir, RELEASE_CURRENT_LINK), PathBuf::from("0.3.1"));
        assert_eq!(link_target(&dir, RELEASE_PREVIOUS_LINK), PathBuf::from("0.3.0"));

        // A broken current link is reported before anything is touched.
        let cur = dir.join(RELEASES_DIRNAME).join(RELEASE_CURRENT_LINK);
        std::fs::remove_file(&cur).unwrap();
        std::os::unix::fs::symlink("9.9.9", &cur).unwrap();
        let err = switch_current(&dir, &v030).unwrap_err().to_string();
        assert!(err.contains("dangling"), "{err}");
        assert_eq!(link_target(&dir, RELEASE_CURRENT_LINK), PathBuf::from("9.9.9"));
        assert_eq!(link_target(&dir, RELEASE_PREVIOUS_LINK), PathBuf::from("0.3.0"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn precheck_install_accepts_a_verified_staged_release() {
        let dir = release_test_dir("precheck-ok");
        // 200 KiB: more than three 64 KiB reads, so the streamed hash is
        // actually chunked.
        let body: Vec<u8> = (0..200_000u32).map(|i| (i % 256) as u8).collect();
        let (_, size, sha) = staged_file(&dir, "0.3.0", &body);
        let key = test_signing_key();
        // min_runner == running: the boundary is inclusive.
        let (m, ann) = signed_manifest(&manifest_for("0.3.0", size, &sha, "0.2.1"), &key);
        let running = semver::Version::parse("0.2.1").unwrap();

        let staged = precheck_install(&dir, &running, &ann, Some(&key.verifying_key())).unwrap();
        assert_eq!(staged.manifest, m);
        assert_eq!(staged.path, dir.join(RELEASES_DIRNAME).join("0.3.0").join(RELEASE_BIN_DEFAULT));
        // A check, not an install: no link was created.
        assert!(!dir.join(RELEASES_DIRNAME).join(RELEASE_CURRENT_LINK).exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn precheck_install_refuses_bad_signature_and_downgrade() {
        let dir = release_test_dir("precheck-sign");
        let body: Vec<u8> = (0..1_000u32).map(|i| (i % 256) as u8).collect();
        let (_, size, sha) = staged_file(&dir, "0.3.0", &body);
        let key = test_signing_key();
        let (_, ann) = signed_manifest(&manifest_for("0.3.0", size, &sha, "0.2.1"), &key);
        let running = semver::Version::parse("0.2.1").unwrap();

        // Baseline: the signing key's pubkey accepts it.
        precheck_install(&dir, &running, &ann, Some(&key.verifying_key())).unwrap();

        // Signed by somebody else: another key's pubkey rejects it.
        let stranger = test_signing_key();
        let err = precheck_install(&dir, &running, &ann, Some(&stranger.verifying_key()))
            .unwrap_err()
            .to_string();
        assert!(err.contains("signature"), "{err}");

        // No key at all: fail-closed.
        let err = precheck_install(&dir, &running, &ann, None).unwrap_err().to_string();
        assert!(err.contains("no release key"), "{err}");

        // Downgrade: a properly signed 0.2.0 while running 0.3.0 — and the
        // running version itself — refused before the file is even looked at.
        let running_new = semver::Version::parse("0.3.0").unwrap();
        let (_, ann_old) = signed_manifest(&manifest_for("0.2.0", size, &sha, "0.2.0"), &key);
        let err = precheck_install(&dir, &running_new, &ann_old, Some(&key.verifying_key()))
            .unwrap_err()
            .to_string();
        assert!(err.contains("downgrade") && err.contains("0.2.0"), "{err}");
        let err = precheck_install(&dir, &running_new, &ann, Some(&key.verifying_key()))
            .unwrap_err()
            .to_string();
        assert!(err.contains("downgrade"), "{err}");
        assert!(!dir.join(RELEASES_DIRNAME).join(RELEASE_CURRENT_LINK).exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn precheck_install_refuses_wrong_size_hash_and_old_node() {
        let dir = release_test_dir("precheck-bad");
        let body: Vec<u8> = (0..1_000u32).map(|i| (i % 256) as u8).collect();
        let (_, size, sha) = staged_file(&dir, "0.3.0", &body);
        let key = test_signing_key();
        let pubkey = key.verifying_key();
        let running = semver::Version::parse("0.2.1").unwrap();
        let check = |m: &ReleaseManifest| {
            let (_, ann) = signed_manifest(m, &key);
            precheck_install(&dir, &running, &ann, Some(&pubkey))
                .unwrap_err()
                .to_string()
        };

        // The staged file carries one byte more than the manifest promises.
        let mut extra = body.clone();
        extra.push(b'x');
        staged_file(&dir, "0.3.0", &extra);
        let err = check(&manifest_for("0.3.0", size, &sha, "0.2.1"));
        assert!(err.contains("wrong size") && err.contains("expected 1000"), "{err}");

        // Right size, different bytes.
        let mut other = body.clone();
        other[0] ^= 0xff;
        staged_file(&dir, "0.3.0", &other);
        let err = check(&manifest_for("0.3.0", size, &sha, "0.2.1"));
        assert!(err.contains("wrong sha256"), "{err}");

        // Node too old for the artifact's min_runner.
        let err = check(&manifest_for("0.3.0", size, &sha, "0.3.0"));
        assert!(err.contains("too old") && err.contains("0.3.0"), "{err}");

        // Nothing staged for that version at all.
        let err = check(&manifest_for("0.5.0", size, &sha, "0.2.1"));
        assert!(err.contains("not staged") && err.contains("0.5.0"), "{err}");
        assert!(!dir.join(RELEASES_DIRNAME).join("0.5.0").exists());

        // Staged without the execute bit.
        staged_file(&dir, "0.3.0", &body);
        let file = dir.join(RELEASES_DIRNAME).join("0.3.0").join(RELEASE_BIN_DEFAULT);
        std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o644))
            .unwrap();
        let err = check(&manifest_for("0.3.0", size, &sha, "0.2.1"));
        assert!(err.contains("not executable"), "{err}");

        // The refusals repaired nothing: same bytes, same mode, no link.
        assert_eq!(std::fs::read(&file).unwrap(), body);
        let perms = std::fs::metadata(&file).unwrap().permissions();
        let mode = std::os::unix::fs::PermissionsExt::mode(&perms);
        assert_eq!(mode & 0o777, 0o644);
        assert!(!dir.join(RELEASES_DIRNAME).join(RELEASE_CURRENT_LINK).exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_releases_keeps_current_previous_and_limit() {
        let dir = release_test_dir("prune");
        let vs: Vec<semver::Version> = ["0.3.0", "0.3.1", "0.3.2", "0.3.3", "0.3.4"]
            .into_iter()
            .map(|v| staged_file(&dir, v, b"bin").0)
            .collect();
        // current = 0.3.4, previous = 0.3.3.
        switch_current(&dir, &vs[3]).unwrap();
        switch_current(&dir, &vs[4]).unwrap();
        let releases = dir.join(RELEASES_DIRNAME);
        // The daemon's/launcher's markers, a stray .part and a plain file
        // with a version for a name: none of them is a release directory.
        std::fs::write(releases.join(".attempt"), "1").unwrap();
        std::fs::write(releases.join(".pending"), "0.3.4").unwrap();
        std::fs::write(releases.join("echoeye.part"), b"").unwrap();
        std::fs::write(releases.join("0.3.5"), b"a file, not a release").unwrap();
        std::fs::create_dir_all(releases.join("not-a-version")).unwrap();

        // Five directories, keep 3: the two oldest go, the spare stays.
        let removed = prune_releases(&dir, RELEASES_KEEP_DEFAULT, &[]).unwrap();
        assert_eq!(removed, vec![vs[0].clone(), vs[1].clone()]);
        assert_eq!(
            release_dirs(&dir).unwrap(),
            vec![vs[4].clone(), vs[3].clone(), vs[2].clone()]
        );
        assert!(!releases.join("0.3.0").exists() && !releases.join("0.3.1").exists());
        assert!(releases.join("0.3.2").is_dir());
        assert_eq!(current_version(&dir).unwrap(), Some(vs[4].clone()));
        assert_eq!(previous_version(&dir).unwrap(), Some(vs[3].clone()));
        assert_eq!(std::fs::read_to_string(releases.join(".attempt")).unwrap(), "1");
        assert_eq!(std::fs::read_to_string(releases.join(".pending")).unwrap(), "0.3.4");
        assert!(releases.join("echoeye.part").is_file());
        assert!(releases.join("0.3.5").is_file());
        assert!(releases.join("not-a-version").is_dir());

        // Within the limit already: nothing to do.
        assert!(prune_releases(&dir, RELEASES_KEEP_DEFAULT, &[]).unwrap().is_empty());
        assert_eq!(release_dirs(&dir).unwrap().len(), 3);

        // keep = 0: the unprotected spare goes; the two links stay whatever.
        let removed = prune_releases(&dir, 0, &[]).unwrap();
        assert_eq!(removed, vec![vs[2].clone()]);
        assert_eq!(release_dirs(&dir).unwrap(), vec![vs[4].clone(), vs[3].clone()]);
        assert_eq!(current_version(&dir).unwrap(), Some(vs[4].clone()));
        assert_eq!(previous_version(&dir).unwrap(), Some(vs[3].clone()));
        assert!(prune_releases(&dir, 0, &[]).unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_releases_never_touches_protected_even_over_limit() {
        let dir = release_test_dir("prune-protected");
        let vs: Vec<semver::Version> = ["0.3.0", "0.3.1", "0.3.2"]
            .into_iter()
            .map(|v| staged_file(&dir, v, b"bin").0)
            .collect();
        // current = 0.3.2, previous = 0.3.1.
        switch_current(&dir, &vs[1]).unwrap();
        switch_current(&dir, &vs[2]).unwrap();

        // Three directories, limit one — and all three protected: nothing goes.
        assert!(prune_releases(&dir, 1, &[vs[0].clone()]).unwrap().is_empty());
        assert_eq!(
            release_dirs(&dir).unwrap(),
            vec![vs[2].clone(), vs[1].clone(), vs[0].clone()]
        );

        // Without the extra protection the oldest is the one to go — and
        // only it, the limit notwithstanding.
        let removed = prune_releases(&dir, 1, &[]).unwrap();
        assert_eq!(removed, vec![vs[0].clone()]);
        assert_eq!(release_dirs(&dir).unwrap(), vec![vs[2].clone(), vs[1].clone()]);
        assert!(!dir.join(RELEASES_DIRNAME).join("0.3.0").exists());
        assert_eq!(current_version(&dir).unwrap(), Some(vs[2].clone()));
        assert_eq!(previous_version(&dir).unwrap(), Some(vs[1].clone()));

        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Stage 6a: the pure update state machine, `relstat` and the wave gate.
/// No I/O anywhere — no tmp dirs needed.
#[cfg(test)]
mod update_tests {
    use super::*;
    use ReleaseState::*;

    fn v(s: &str) -> semver::Version {
        semver::Version::parse(s).unwrap()
    }

    /// A fully eligible manifest candidate (key, artifact, no pin).
    fn cand(ver: &str) -> CandidateFacts {
        CandidateFacts {
            version: v(ver),
            min_runner: v("0.2.0"),
            pin: None,
            has_key: true,
            artifact_for_platform: true,
        }
    }

    fn facts() -> StepFacts {
        StepFacts {
            running: v("0.2.0"),
            mode: UpdateMode::Auto,
            now_secs: 1000,
            attempt: None,
            candidate: None,
            wave_ready: false,
            wave_reason: String::new(),
            unit_name_set: true,
            rollback_available: true,
        }
    }

    fn in_state(s: ReleaseState) -> UpdateState {
        let mut st = UpdateState::new(1000);
        st.state = s;
        st
    }

    fn step(st: &UpdateState, event: UpdateEvent, f: &StepFacts) -> UpdateState {
        update_step(st, event, f).unwrap()
    }

    fn failed(reason: &str, sources_left: usize, attempts_used: usize, bad_sources: usize) -> UpdateEvent {
        UpdateEvent::DownloadFailed {
            reason: reason.into(),
            sources_left,
            attempts_used,
            bad_sources,
        }
    }

    #[test]
    fn update_state_json_uses_kebab_case_names_and_defaults() {
        // Fields in schema (declaration) order — this is the wire order of `to_string`.
        const FIELD_ORDER: [&str; 9] = [
            "state",
            "target",
            "pending",
            "previous",
            "last_attempt",
            "blocked",
            "reason",
            "target_seen_at",
            "updated_at",
        ];
        let fresh = UpdateState::new(5);
        let json = serde_json::to_value(&fresh).unwrap();
        let keys: Vec<&str> = json.as_object().unwrap().keys().map(|k| k.as_str()).collect();
        // `to_value` stores keys in a BTreeMap, so only the key set is checkable there.
        let mut sorted = FIELD_ORDER;
        sorted.sort_unstable();
        assert_eq!(keys, sorted, "key set must match the schema fields");
        // Real wire order: locate `"name":` in the serialized string, positions must grow.
        let text = serde_json::to_string(&fresh).unwrap();
        let mut last_pos: Option<usize> = None;
        for name in FIELD_ORDER {
            let needle = format!("\"{name}\":");
            let pos = text
                .find(&needle)
                .unwrap_or_else(|| panic!("{name:?} missing in {text}"));
            if let Some(before) = last_pos {
                assert!(
                    pos > before,
                    "{name:?} at {pos} must follow the previous field at {before}: {text}"
                );
            }
            last_pos = Some(pos);
        }
        assert_eq!(json["state"], "idle");
        assert_eq!(json["target"], serde_json::Value::Null);
        assert_eq!(json["pending"], serde_json::Value::Null);
        assert_eq!(json["blocked"], serde_json::json!([]));
        assert_eq!(json["reason"], "");
        assert_eq!(json["updated_at"].as_u64(), Some(5));

        // Unknown fields are ignored, missing ones take defaults.
        let back: UpdateState = serde_json::from_str(r#"{"state":"rolling-back","future_field":1}"#).unwrap();
        assert_eq!(back.state, RollingBack);
        assert_eq!(back.target, None);
        assert_eq!(back.pending, None);
        assert_eq!(back.previous, None);
        assert_eq!(back.last_attempt, None);
        assert!(back.blocked.is_empty());
        assert_eq!(back.reason, "");
        assert_eq!(back.target_seen_at, None);
        assert_eq!(back.updated_at, 0);

        // Versions travel as plain strings, nulls stay nulls.
        let full = UpdateState {
            state: Pending,
            target: Some(v("0.3.0")),
            pending: Some(PendingMarker {
                version: v("0.3.0"),
                since: 7,
            }),
            previous: Some(v("0.2.0")),
            last_attempt: Some(AttemptRecord {
                version: v("0.2.9"),
                outcome: AttemptOutcome::Failed,
                reason: "sha256 mismatch".into(),
                at: 6,
            }),
            blocked: vec![v("0.2.9")],
            reason: "r".into(),
            target_seen_at: Some(3),
            updated_at: 8,
        };
        let text = serde_json::to_string(&full).unwrap();
        assert!(text.contains(r#""target":"0.3.0""#), "{text}");
        assert!(text.contains(r#""pending":{"version":"0.3.0","since":7}"#), "{text}");
        assert!(text.contains(r#""blocked":["0.2.9"]"#), "{text}");
        assert!(text.contains(r#""outcome":"failed""#), "{text}");
        assert!(text.contains(r#""state":"pending""#), "{text}");
        let back: UpdateState = serde_json::from_str(&text).unwrap();
        assert_eq!(back, full);

        for s in ReleaseState::ALL {
            let text = serde_json::to_string(&s).unwrap();
            assert_eq!(text, format!("\"{}\"", s.as_str()));
            let back: ReleaseState = serde_json::from_str(&text).unwrap();
            assert_eq!(back, s);
        }

        assert_eq!(UpdateMode::default(), UpdateMode::Manual);
        for (m, word) in [
            (UpdateMode::Auto, "auto"),
            (UpdateMode::Staged, "staged"),
            (UpdateMode::Manual, "manual"),
        ] {
            let text = serde_json::to_string(&m).unwrap();
            assert_eq!(text, format!("\"{word}\""));
            let back: UpdateMode = serde_json::from_str(&text).unwrap();
            assert_eq!(back, m);
        }
        let empty: UpdateState = serde_json::from_str("{}").unwrap();
        assert_eq!(empty.state, Idle);
        assert_eq!(empty, UpdateState::new(0));

        for (o, word) in [
            (AttemptOutcome::Healthy, "healthy"),
            (AttemptOutcome::RolledBack, "rolled-back"),
            (AttemptOutcome::Failed, "failed"),
        ] {
            let text = serde_json::to_string(&o).unwrap();
            assert_eq!(text, format!("\"{word}\""));
            let back: AttemptOutcome = serde_json::from_str(&text).unwrap();
            assert_eq!(back, o);
        }
    }

    #[test]
    fn started_without_pending_goes_idle_and_keeps_last_attempt() {
        let mut st = in_state(Healthy);
        st.target = Some(v("0.3.0"));
        st.previous = Some(v("0.2.0"));
        st.last_attempt = Some(AttemptRecord {
            version: v("0.3.0"),
            outcome: AttemptOutcome::Healthy,
            reason: "health gate passed".into(),
            at: 900,
        });
        st.blocked.push(v("0.1.0"));
        st.reason = "что-то".into();

        let out = step(&st, UpdateEvent::Started, &facts());
        assert_eq!(out.state, Idle);
        assert_eq!(out.reason, "");
        assert_eq!(out.last_attempt, st.last_attempt);
        assert_eq!(out.target, Some(v("0.3.0")));
        assert_eq!(out.previous, Some(v("0.2.0")));
        assert_eq!(out.blocked, vec![v("0.1.0")]);
        assert_eq!(out.pending, None);
        assert_eq!(out.updated_at, 1000);
        // The input is not mutated.
        assert_eq!(st.state, Healthy);
        assert_eq!(st.reason, "что-то");

        // Same from Blocked and Failed.
        for s in [Blocked, Failed, RolledBack] {
            let out = step(&in_state(s), UpdateEvent::Started, &facts());
            assert_eq!(out.state, Idle);
            assert_eq!(out.reason, "");
        }
    }

    #[test]
    fn started_as_candidate_stays_pending() {
        let mut st = in_state(Healthy);
        st.pending = Some(PendingMarker {
            version: v("0.3.0"),
            since: 995,
        });
        st.target = Some(v("0.3.0"));
        st.previous = Some(v("0.2.0"));
        st.reason = "r".into();
        let mut f = facts();
        f.running = v("0.3.0");

        let out = step(&st, UpdateEvent::Started, &f);
        assert_eq!(out.state, Pending);
        assert_eq!(out.pending, st.pending);
        assert_eq!(out.target, st.target);
        assert_eq!(out.previous, st.previous);
        assert_eq!(out.reason, "r");
        assert!(out.blocked.is_empty());
        assert_eq!(out.last_attempt, None);
    }

    #[test]
    fn started_on_previous_marks_rolled_back_and_blocks_version() {
        let mut st = in_state(Pending);
        st.pending = Some(PendingMarker {
            version: v("0.3.0"),
            since: 995,
        });
        st.target = Some(v("0.3.0"));
        st.previous = Some(v("0.2.0"));
        st.reason = "".into();

        let out = step(&st, UpdateEvent::Started, &facts());
        assert_eq!(out.state, RolledBack);
        assert_eq!(out.pending, None);
        let last = out.last_attempt.as_ref().unwrap();
        assert_eq!(last.version, v("0.3.0"));
        assert_eq!(last.outcome, AttemptOutcome::RolledBack);
        assert_eq!(last.reason, "restarted on previous before health gate passed");
        assert_eq!(last.at, 1000);
        assert_eq!(out.blocked, vec![v("0.3.0")]);
        assert!(out.reason.contains("откат"), "{}", out.reason);
        assert!(out.reason.contains("0.3.0"), "{}", out.reason);
        assert_eq!(out.target, Some(v("0.3.0")));
        assert_eq!(out.previous, Some(v("0.2.0")));
        assert_eq!(st.pending.as_ref().unwrap().version, v("0.3.0"));

        // The deny-list entry is not duplicated.
        st.blocked.push(v("0.3.0"));
        let out = step(&st, UpdateEvent::Started, &facts());
        assert_eq!(out.blocked, vec![v("0.3.0")]);
    }

    #[test]
    fn started_after_rolling_back_is_rolled_back() {
        let mut st = in_state(RollingBack);
        st.reason = "откат: health: не отвечает 120 с".into();
        st.target = Some(v("0.3.0"));
        st.blocked.push(v("0.3.0"));

        let out = step(&st, UpdateEvent::Started, &facts());
        assert_eq!(out.state, RolledBack);
        assert_eq!(out.reason, "откат: health: не отвечает 120 с");
        assert_eq!(out.pending, None);
        assert_eq!(out.blocked, vec![v("0.3.0")]);
        assert_eq!(out.last_attempt, st.last_attempt);
    }

    #[test]
    fn tick_idle_with_eligible_manifest_goes_waiting() {
        let st = in_state(Idle);
        let mut f = facts();
        f.candidate = Some(cand("0.3.0"));

        let out = step(&st, UpdateEvent::Tick, &f);
        assert_eq!(out.state, Waiting);
        assert_eq!(out.target, Some(v("0.3.0")));
        assert_eq!(out.target_seen_at, Some(1000));
        assert_eq!(out.reason, "");
        assert_eq!(out.updated_at, 1000);

        // The anchor is written once, not on every tick.
        let mut f2 = facts();
        f2.now_secs = 1015;
        f2.candidate = Some(cand("0.3.0"));
        let out2 = step(&out, UpdateEvent::Tick, &f2);
        assert_eq!(out2.state, Waiting);
        assert_eq!(out2.target_seen_at, Some(1000));
        assert_eq!(out2.updated_at, 1015);

        // The same from the other "resting" states; a stale reason is
        // cleared, the attempt memory is kept.
        for s in [Healthy, RolledBack, Failed] {
            let mut st = in_state(s);
            st.reason = "старая причина".into();
            st.last_attempt = Some(AttemptRecord {
                version: v("0.2.9"),
                outcome: AttemptOutcome::Healthy,
                reason: "ok".into(),
                at: 1,
            });
            let out = step(&st, UpdateEvent::Tick, &f);
            assert_eq!(out.state, Waiting, "{s:?}");
            assert_eq!(out.target, Some(v("0.3.0")), "{s:?}");
            assert_eq!(out.reason, "", "{s:?}");
            assert_eq!(out.last_attempt, st.last_attempt, "{s:?}");
        }

        // Blocked whose condition lifted: an already set anchor stays.
        let mut st = in_state(Blocked);
        st.reason = "manual: ...".into();
        st.target_seen_at = Some(900);
        let out = step(&st, UpdateEvent::Tick, &f);
        assert_eq!(out.state, Waiting);
        assert_eq!(out.target_seen_at, Some(900));
        assert_eq!(out.reason, "");
    }

    #[test]
    fn tick_idle_blocked_reasons_in_order() {
        let st = in_state(Idle);

        // Order: the mode is the first condition, even without a key.
        let mut f = facts();
        let mut c = cand("0.3.0");
        c.has_key = false;
        f.candidate = Some(c);
        f.mode = UpdateMode::Manual;
        let out = step(&st, UpdateEvent::Tick, &f);
        assert_eq!(out.state, Blocked);
        assert_eq!(out.reason, "manual: режим manual — узел не обновляется сам");
        assert_eq!(out.target, Some(v("0.3.0")));
        assert_eq!(out.target_seen_at, Some(1000));
        assert_eq!(out.pending, None);

        let mut f = facts();
        let mut c = cand("0.3.0");
        c.has_key = false;
        f.candidate = Some(c);
        let out = step(&st, UpdateEvent::Tick, &f);
        assert_eq!(out.state, Blocked);
        assert_eq!(out.reason, "нет ключа: бинарь собран без pubkey");

        // "too old" is checked before the artifact.
        let mut f = facts();
        let mut c = cand("0.3.0");
        c.min_runner = v("0.3.0");
        c.artifact_for_platform = false;
        f.candidate = Some(c);
        let out = step(&st, UpdateEvent::Tick, &f);
        assert_eq!(out.state, Blocked);
        assert_eq!(out.reason, "too old: нужно ≥ 0.3.0");

        let mut f = facts();
        let mut c = cand("0.3.0");
        c.artifact_for_platform = false;
        f.candidate = Some(c);
        let out = step(&st, UpdateEvent::Tick, &f);
        assert_eq!(out.state, Blocked);
        assert_eq!(out.reason, "нет артефакта для платформы этой ноды");

        // The deny-list is checked before the pin.
        let mut blocked_st = in_state(Idle);
        blocked_st.blocked.push(v("0.3.0"));
        let mut f = facts();
        let mut c = cand("0.3.0");
        c.pin = Some(v("0.4.0"));
        f.candidate = Some(c);
        let out = step(&blocked_st, UpdateEvent::Tick, &f);
        assert_eq!(out.state, Blocked);
        assert_eq!(
            out.reason,
            "заблокировано: 0.3.0 в локальном списке (release unblock 0.3.0)"
        );
        assert_eq!(out.blocked, vec![v("0.3.0")]);

        let mut f = facts();
        let mut c = cand("0.3.0");
        c.pin = Some(v("0.4.0"));
        f.candidate = Some(c);
        let out = step(&st, UpdateEvent::Tick, &f);
        assert_eq!(out.state, Blocked);
        assert_eq!(out.reason, "pin 0.4.0: цель 0.3.0 не совпадает");

        // A matching pin is fine; running == min_runner is fine too.
        let mut f = facts();
        let mut c = cand("0.3.0");
        c.pin = Some(v("0.3.0"));
        f.candidate = Some(c);
        assert_eq!(step(&st, UpdateEvent::Tick, &f).state, Waiting);

        // Not newer than running: nothing to do at all.
        let mut f = facts();
        f.candidate = Some(cand("0.2.0"));
        let out = step(&st, UpdateEvent::Tick, &f);
        assert_eq!(out.state, Idle);
        assert_eq!(out.target, None);
        assert_eq!(out.reason, "");
        assert_eq!(out.target_seen_at, None);
    }

    #[test]
    fn tick_waiting_wave_ready_goes_downloading_or_waits_with_reason() {
        let mut st = in_state(Waiting);
        st.target = Some(v("0.3.0"));
        st.target_seen_at = Some(900);

        let mut f = facts();
        f.candidate = Some(cand("0.3.0"));
        f.wave_ready = true;
        let out = step(&st, UpdateEvent::Tick, &f);
        assert_eq!(out.state, Downloading);
        assert_eq!(out.reason, "");
        assert_eq!(out.target, Some(v("0.3.0")));
        assert_eq!(out.target_seen_at, Some(900));

        let mut f = facts();
        f.candidate = Some(cand("0.3.0"));
        f.wave_reason = "жду волну 0: healthy 10 с из 300 с".into();
        let out = step(&st, UpdateEvent::Tick, &f);
        assert_eq!(out.state, Waiting);
        assert_eq!(out.reason, "жду волну 0: healthy 10 с из 300 с");

        // An empty wave reason gets the generic text.
        let mut f = facts();
        f.candidate = Some(cand("0.3.0"));
        let out = step(&st, UpdateEvent::Tick, &f);
        assert_eq!(out.state, Waiting);
        assert_eq!(out.reason, "жду волну");

        // No candidate: nothing changes.
        let out = step(&st, UpdateEvent::Tick, &facts());
        assert_eq!(out, st);

        // Manual mode blocks right away.
        let mut f = facts();
        f.candidate = Some(cand("0.3.0"));
        f.mode = UpdateMode::Manual;
        let out = step(&st, UpdateEvent::Tick, &f);
        assert_eq!(out.state, Blocked);
        assert_eq!(out.reason, "manual: режим manual — узел не обновляется сам");
        assert_eq!(out.target, Some(v("0.3.0")));
    }

    #[test]
    fn download_finished_goes_staged() {
        let mut st = in_state(Downloading);
        st.target = Some(v("0.3.0"));
        st.target_seen_at = Some(900);
        st.reason = "источник не сошёлся: x; пробую следующий".into();

        let out = step(&st, UpdateEvent::DownloadFinished, &facts());
        assert_eq!(out.state, Staged);
        assert_eq!(out.reason, "");
        assert_eq!(out.target, Some(v("0.3.0")));
        assert_eq!(out.target_seen_at, Some(900));
        assert_eq!(out.pending, None);
        assert_eq!(out.previous, None);
        assert_eq!(st.state, Downloading);
    }

    #[test]
    fn download_failed_tries_next_source_while_attempts_and_sources_left() {
        let mut st = in_state(Downloading);
        st.target = Some(v("0.3.0"));

        // 1 attempt used, 1 bad source, 2 sources left: keep going.
        let out = step(&st, failed("sha256 не сошёлся", 2, 1, 1), &facts());
        assert_eq!(out.state, Downloading);
        assert_eq!(out.reason, "источник не сошёлся: sha256 не сошёлся; пробую следующий");
        assert_eq!(out.target, Some(v("0.3.0")));
        assert_eq!(out.blocked, Vec::new());
        assert_eq!(out.last_attempt, None);

        // 2 bad sources but attempts < 3: still keep going.
        let out = step(&st, failed("size mismatch", 1, 2, 2), &facts());
        assert_eq!(out.state, Downloading);
        assert!(out.reason.starts_with("источник не сошёлся"), "{}", out.reason);

        // No bad source yet, 2 attempts used, 2 sources left: keep going.
        let out = step(&st, failed("timeout", 2, 2, 0), &facts());
        assert_eq!(out.state, Downloading);
        assert_eq!(out.reason, "источник не сошёлся: timeout; пробую следующий");
        assert_eq!(out.updated_at, 1000);
    }

    #[test]
    fn download_failed_with_two_bad_sources_goes_failed() {
        let mut st = in_state(Downloading);
        st.target = Some(v("0.3.0"));
        st.target_seen_at = Some(900);

        let out = step(&st, failed("sha256 не сошёлся", 2, 3, 2), &facts());
        assert_eq!(out.state, Failed);
        assert_eq!(out.reason, "failed: sha256 не сошёлся");
        assert_eq!(
            out.last_attempt,
            Some(AttemptRecord {
                version: v("0.3.0"),
                outcome: AttemptOutcome::Failed,
                reason: "sha256 не сошёлся".into(),
                at: 1000,
            })
        );
        assert_eq!(out.blocked, vec![v("0.3.0")]);
        assert_eq!(out.target, Some(v("0.3.0")));
        assert_eq!(out.pending, None);

        // Already in the deny-list: no duplicate.
        let mut st = st.clone();
        st.blocked.push(v("0.3.0"));
        let out = step(&st, failed("sha256 не сошёлся", 0, 5, 3), &facts());
        assert_eq!(out.state, Failed);
        assert_eq!(out.blocked, vec![v("0.3.0")]);
    }

    #[test]
    fn download_failed_without_sources_goes_waiting() {
        let mut st = in_state(Downloading);
        st.target = Some(v("0.3.0"));
        st.target_seen_at = Some(900);

        // No sources at all: back to waiting, not counted as an attempt.
        let out = step(&st, failed("никто не имеет 0.3.0", 0, 0, 0), &facts());
        assert_eq!(out.state, Waiting);
        assert_eq!(out.reason, "нет источника: никто не имеет 0.3.0");
        assert_eq!(out.last_attempt, None);
        assert!(out.blocked.is_empty());
        assert_eq!(out.target_seen_at, Some(900));

        // Attempts exhausted with fewer than 2 bad sources: wait, not fail.
        let out = step(&st, failed("timeout", 1, 3, 1), &facts());
        assert_eq!(out.state, Waiting);
        assert_eq!(out.reason, "попытки исчерпаны: timeout");
        assert_eq!(out.last_attempt, None);
        assert!(out.blocked.is_empty());

        // No sources AND attempts exhausted, but < 2 bad sources: still waits.
        let out = step(&st, failed("timeout", 0, 3, 0), &facts());
        assert_eq!(out.state, Waiting);
        assert_eq!(out.reason, "нет источника: timeout");
    }

    #[test]
    fn tick_staged_auto_goes_pending_with_marker_and_previous() {
        let mut st = in_state(Staged);
        st.target = Some(v("0.3.0"));
        st.previous = Some(v("0.1.0"));
        st.target_seen_at = Some(900);
        st.reason = "manual: примените руками — release apply 0.3.0".into();
        let mut f = facts();
        f.wave_ready = true;
        // The same manifest is not "newer": the staged one is applied.
        f.candidate = Some(cand("0.3.0"));

        let out = step(&st, UpdateEvent::Tick, &f);
        assert_eq!(out.state, Pending);
        assert_eq!(
            out.pending,
            Some(PendingMarker {
                version: v("0.3.0"),
                since: 1000,
            })
        );
        assert_eq!(out.previous, Some(v("0.2.0")));
        assert_eq!(out.target, Some(v("0.3.0")));
        assert_eq!(out.target_seen_at, Some(900));
        assert_eq!(out.reason, "");
        assert_eq!(out.last_attempt, None);
        assert_eq!(st.state, Staged);
        assert_eq!(st.pending, None);

        // Without any candidate the staged version is applied just the same.
        let mut f = facts();
        f.wave_ready = true;
        let out = step(&st, UpdateEvent::Tick, &f);
        assert_eq!(out.state, Pending);
        assert_eq!(out.pending.as_ref().unwrap().version, v("0.3.0"));

        // Pending and RollingBack ignore ticks.
        let out = step(&out, UpdateEvent::Tick, &f);
        assert_eq!(out.state, Pending);
        let mut rb = in_state(RollingBack);
        rb.reason = "откат: x".into();
        let out = step(&rb, UpdateEvent::Tick, &f);
        assert_eq!(out.state, RollingBack);
        assert_eq!(out.reason, "откат: x");
    }

    #[test]
    fn tick_staged_waits_in_manual_or_staged_mode_or_without_unit() {
        let mut st = in_state(Staged);
        st.target = Some(v("0.3.0"));

        let mut f = facts();
        f.mode = UpdateMode::Manual;
        f.wave_ready = true;
        let out = step(&st, UpdateEvent::Tick, &f);
        assert_eq!(out.state, Staged);
        assert_eq!(out.reason, "manual: примените руками — release apply 0.3.0");
        assert_eq!(out.pending, None);

        let mut f = facts();
        f.mode = UpdateMode::Staged;
        f.wave_ready = true;
        let out = step(&st, UpdateEvent::Tick, &f);
        assert_eq!(out.state, Staged);
        assert_eq!(out.reason, "staged: примените руками — release apply 0.3.0");
        assert_eq!(out.pending, None);

        // The wave is checked before the unit: with the wave not ready the
        // reason is the wave's, even without EM_UNIT_NAME.
        let mut f = facts();
        f.wave_ready = false;
        f.wave_reason = "жду волну 0: healthy 10 с из 300 с".into();
        f.unit_name_set = false;
        let out = step(&st, UpdateEvent::Tick, &f);
        assert_eq!(out.state, Staged);
        assert_eq!(out.reason, "жду волну 0: healthy 10 с из 300 с");

        let mut f = facts();
        f.wave_ready = true;
        f.unit_name_set = false;
        let out = step(&st, UpdateEvent::Tick, &f);
        assert_eq!(out.state, Staged);
        assert_eq!(out.reason, "нет EM_UNIT_NAME: рестарт руками — release apply 0.3.0");
        assert_eq!(out.pending, None);
        assert_eq!(out.previous, None);

        // A manual apply ignores mode, wave and unit.
        let mut f = facts();
        f.mode = UpdateMode::Manual;
        let out = step(&st, UpdateEvent::ApplyRequested, &f);
        assert_eq!(out.state, Pending);
        assert_eq!(out.pending.as_ref().map(|p| p.version.clone()), Some(v("0.3.0")));
        assert_eq!(out.pending.as_ref().map(|p| p.since), Some(1000));
        assert_eq!(out.previous, Some(v("0.2.0")));
        assert_eq!(out.reason, "");

        let mut f = facts();
        f.wave_ready = false;
        f.unit_name_set = false;
        let out = step(&st, UpdateEvent::ApplyRequested, &f);
        assert_eq!(out.state, Pending);
    }

    #[test]
    fn apply_without_rollback_target_goes_blocked_no_previous_release() {
        let mut st = in_state(Staged);
        st.target = Some(v("0.3.0"));
        let mut f = facts();
        f.wave_ready = true;
        f.rollback_available = false;

        // Auto tick.
        let out = step(&st, UpdateEvent::Tick, &f);
        assert_eq!(out.state, Blocked);
        assert_eq!(out.reason, "no previous release: нет releases/0.2.0/ на диске");
        assert_eq!(out.pending, None);
        assert_eq!(out.previous, None);
        assert_eq!(out.target, Some(v("0.3.0")));

        // Manual apply too: no rollback target means no switch.
        let out = step(&st, UpdateEvent::ApplyRequested, &f);
        assert_eq!(out.state, Blocked);
        assert!(out.reason.starts_with("no previous release"), "{}", out.reason);
        assert_eq!(out.pending, None);

        // And it is checked before the mode.
        let mut f2 = facts();
        f2.rollback_available = false;
        f2.mode = UpdateMode::Manual;
        let out = step(&st, UpdateEvent::Tick, &f2);
        assert_eq!(out.state, Blocked);
        assert!(out.reason.starts_with("no previous release"), "{}", out.reason);
    }

    #[test]
    fn tick_staged_newer_manifest_goes_waiting_with_new_target() {
        let mut st = in_state(Staged);
        st.target = Some(v("0.3.0"));
        st.target_seen_at = Some(500);
        st.reason = "manual: примените руками — release apply 0.3.0".into();

        // A newer manifest wins over any wait, manual mode included.
        let mut f = facts();
        f.candidate = Some(cand("0.3.1"));
        f.mode = UpdateMode::Manual;
        let out = step(&st, UpdateEvent::Tick, &f);
        assert_eq!(out.state, Waiting);
        assert_eq!(out.target, Some(v("0.3.1")));
        assert_eq!(out.target_seen_at, Some(500));
        assert_eq!(out.reason, "");
        assert_eq!(out.pending, None);
        assert_eq!(out.previous, None);

        // No anchor yet: it is written.
        let mut st2 = in_state(Staged);
        st2.target = Some(v("0.3.0"));
        let out = step(&st2, UpdateEvent::Tick, &f);
        assert_eq!(out.state, Waiting);
        assert_eq!(out.target_seen_at, Some(1000));

        // An older or equal manifest does not displace the staged one.
        let mut f2 = facts();
        f2.candidate = Some(cand("0.3.0"));
        f2.mode = UpdateMode::Manual;
        let out = step(&st, UpdateEvent::Tick, &f2);
        assert_eq!(out.state, Staged);
        assert_eq!(out.target, Some(v("0.3.0")));
    }

    #[test]
    fn health_gate_passed_goes_healthy() {
        let mut st = in_state(Pending);
        st.target = Some(v("0.3.0"));
        st.pending = Some(PendingMarker {
            version: v("0.3.0"),
            since: 990,
        });
        st.previous = Some(v("0.2.0"));

        let out = step(
            &st,
            UpdateEvent::HealthGate {
                passed: true,
                reason: String::new(),
            },
            &facts(),
        );
        assert_eq!(out.state, Healthy);
        assert_eq!(out.pending, None);
        assert_eq!(
            out.last_attempt,
            Some(AttemptRecord {
                version: v("0.3.0"),
                outcome: AttemptOutcome::Healthy,
                reason: "health gate passed".into(),
                at: 1000,
            })
        );
        assert_eq!(out.reason, "");
        assert!(out.blocked.is_empty());
        assert_eq!(out.previous, Some(v("0.2.0")));
        assert_eq!(out.target, Some(v("0.3.0")));
        assert_eq!(st.pending.as_ref().unwrap().version, v("0.3.0"));

        // The gate's own text is kept when given.
        let out = step(
            &st,
            UpdateEvent::HealthGate {
                passed: true,
                reason: "все пункты гейта пройдены".into(),
            },
            &facts(),
        );
        assert_eq!(out.last_attempt.as_ref().unwrap().reason, "все пункты гейта пройдены");

        // The outcome is what the neighbours see through relstat.
        let rs = out.relstat(&v("0.3.0"), vec![v("0.3.0")], UpdateMode::Auto, 0);
        assert_eq!(
            rs.attempt,
            Some(NodeAttempt {
                version: v("0.3.0"),
                outcome: AttemptOutcome::Healthy,
            })
        );
        assert_eq!(rs.wait_reason, None);
    }

    #[test]
    fn health_gate_failed_goes_rolling_back() {
        let mut st = in_state(Pending);
        st.target = Some(v("0.3.0"));
        st.pending = Some(PendingMarker {
            version: v("0.3.0"),
            since: 990,
        });
        st.previous = Some(v("0.2.0"));

        let out = step(
            &st,
            UpdateEvent::HealthGate {
                passed: false,
                reason: "health: не отвечает 120 с".into(),
            },
            &facts(),
        );
        assert_eq!(out.state, RollingBack);
        assert_eq!(out.pending, None);
        let last = out.last_attempt.as_ref().unwrap();
        assert_eq!(last.version, v("0.3.0"));
        assert_eq!(last.outcome, AttemptOutcome::RolledBack);
        assert_eq!(last.reason, "health: не отвечает 120 с");
        assert_eq!(last.at, 1000);
        assert_eq!(out.blocked, vec![v("0.3.0")]);
        assert_eq!(out.reason, "откат: health: не отвечает 120 с");
        assert_eq!(out.previous, Some(v("0.2.0")));
        assert_eq!(out.target, Some(v("0.3.0")));
        assert_eq!(st.state, Pending);

        // Then the restart lands on previous: RolledBack keeps the reason.
        let out = step(&out, UpdateEvent::Started, &facts());
        assert_eq!(out.state, RolledBack);
        assert_eq!(out.reason, "откат: health: не отвечает 120 с");
        assert_eq!(out.blocked, vec![v("0.3.0")]);

        // The failed outcome is what blocks the neighbours (rule Б).
        let rs = out.relstat(&v("0.2.0"), vec![], UpdateMode::Auto, 1);
        assert_eq!(
            rs.attempt,
            Some(NodeAttempt {
                version: v("0.3.0"),
                outcome: AttemptOutcome::RolledBack,
            })
        );
        // RolledBack is neither Waiting nor Blocked: no wait_reason.
        assert_eq!(rs.wait_reason, None);
    }

    #[test]
    fn tick_blocked_recalculates_to_waiting_or_idle() {
        let mut st = in_state(Blocked);
        st.target = Some(v("0.3.0"));
        st.target_seen_at = Some(900);
        st.reason = "заблокировано: 0.3.0 в локальном списке (release unblock 0.3.0)".into();
        st.blocked.push(v("0.3.0"));
        let mut f = facts();
        f.candidate = Some(cand("0.3.0"));

        // The condition still holds: stay Blocked with the same anchor.
        let out = step(&st, UpdateEvent::Tick, &f);
        assert_eq!(out.state, Blocked);
        assert_eq!(out.reason, st.reason);
        assert_eq!(out.target_seen_at, Some(900));
        assert_eq!(out.blocked, vec![v("0.3.0")]);

        // Unblock: the very next tick goes Waiting with a clean reason.
        let unblocked = step(&out, UpdateEvent::Unblock(v("0.3.0")), &f);
        assert_eq!(unblocked.state, Blocked);
        let out = step(&unblocked, UpdateEvent::Tick, &f);
        assert_eq!(out.state, Waiting);
        assert_eq!(out.reason, "");
        assert!(out.blocked.is_empty());
        assert_eq!(out.target, Some(v("0.3.0")));
        assert_eq!(out.target_seen_at, Some(900));

        // No candidate: Idle, target and deny-list kept, reason cleared.
        let out = step(&st, UpdateEvent::Tick, &facts());
        assert_eq!(out.state, Idle);
        assert_eq!(out.reason, "");
        assert_eq!(out.target, Some(v("0.3.0")));
        assert_eq!(out.blocked, vec![v("0.3.0")]);

        // A different candidate that is blocked too: the target follows it.
        let mut f2 = facts();
        f2.candidate = Some(cand("0.4.0"));
        f2.mode = UpdateMode::Manual;
        let out = step(&st, UpdateEvent::Tick, &f2);
        assert_eq!(out.state, Blocked);
        assert_eq!(out.target, Some(v("0.4.0")));
        assert!(out.reason.starts_with("manual:"), "{}", out.reason);
        assert_eq!(out.target_seen_at, Some(900));
    }

    #[test]
    fn unblock_removes_only_that_version() {
        let mut st = in_state(Blocked);
        st.blocked = vec![v("0.3.0"), v("0.3.1"), v("0.4.0")];
        st.target = Some(v("0.3.1"));
        st.reason = "заблокировано: 0.3.1 в локальном списке (release unblock 0.3.1)".into();

        let out = step(&st, UpdateEvent::Unblock(v("0.3.1")), &facts());
        assert_eq!(out.blocked, vec![v("0.3.0"), v("0.4.0")]);
        assert_eq!(out.state, Blocked);
        assert_eq!(out.reason, st.reason);
        assert_eq!(out.target, Some(v("0.3.1")));
        assert_eq!(out.updated_at, 1000);

        // Idempotent: a version that is not listed is not an error.
        let out = step(&out, UpdateEvent::Unblock(v("0.9.9")), &facts());
        assert_eq!(out.blocked, vec![v("0.3.0"), v("0.4.0")]);

        // Works from any state and never changes it.
        for s in ReleaseState::ALL {
            let mut st = in_state(s);
            st.blocked.push(v("0.3.0"));
            let out = step(&st, UpdateEvent::Unblock(v("0.3.0")), &facts());
            assert!(out.blocked.is_empty(), "{s:?}");
            assert_eq!(out.state, s, "{s:?}");
        }
    }

    #[test]
    fn event_not_applicable_in_state_is_error() {
        let gate = UpdateEvent::HealthGate {
            passed: true,
            reason: String::new(),
        };
        assert!(update_step(&in_state(Idle), UpdateEvent::DownloadFinished, &facts()).is_err());
        assert!(update_step(&in_state(Staged), gate.clone(), &facts()).is_err());
        assert!(update_step(&in_state(Waiting), UpdateEvent::ApplyRequested, &facts()).is_err());
        assert!(update_step(&in_state(Waiting), failed("x", 1, 1, 0), &facts()).is_err());
        assert!(update_step(&in_state(Downloading), gate, &facts()).is_err());

        // The error names both the event and the state.
        let err = update_step(&in_state(Idle), UpdateEvent::DownloadFinished, &facts())
            .unwrap_err()
            .to_string();
        assert!(err.contains("DownloadFinished"), "{err}");
        assert!(err.contains("idle"), "{err}");
        let err = update_step(&in_state(Waiting), UpdateEvent::ApplyRequested, &facts())
            .unwrap_err()
            .to_string();
        assert!(err.contains("ApplyRequested") && err.contains("waiting"), "{err}");

        // A state without target where it is needed is an error too.
        assert!(update_step(&in_state(Staged), UpdateEvent::Tick, &facts()).is_err());
        assert!(update_step(&in_state(Downloading), failed("x", 1, 1, 0), &facts()).is_err());
        let mut pending = in_state(Pending);
        let gate_ok = UpdateEvent::HealthGate {
            passed: true,
            reason: String::new(),
        };
        assert!(update_step(&pending, gate_ok.clone(), &facts()).is_err());
        pending.target = Some(v("0.3.0"));
        assert!(update_step(&pending, gate_ok, &facts()).is_ok());
    }

    /// A neighbour for the wave-gate tests.
    fn peer(
        node: &str,
        wave: u32,
        running: &str,
        attempt: Option<(&str, AttemptOutcome)>,
    ) -> PeerRelstat {
        PeerRelstat {
            node: node.into(),
            wave,
            running: v(running),
            have: Vec::new(),
            attempt: attempt.map(|(ver, outcome)| NodeAttempt {
                version: v(ver),
                outcome,
            }),
            mode: UpdateMode::Manual,
            wait_reason: None,
        }
    }

    /// Wave-gate input with the default soak (300) and fallback (1200).
    fn gate<'a>(
        target: &'a semver::Version,
        my_wave: u32,
        my_blocked: &'a [semver::Version],
        peers: &'a [PeerRelstat],
        now_secs: u64,
        target_seen_at: Option<u64>,
    ) -> WaveGateInput<'a> {
        WaveGateInput {
            target,
            my_wave,
            my_blocked,
            peers,
            now_secs,
            target_seen_at,
            soak_secs: 300,
            fallback_secs: 1200,
        }
    }

    #[test]
    fn node_release_status_is_lenient_and_relstat_maps_state() {
        // Only `running` is required.
        let s: NodeReleaseStatus = serde_json::from_str(r#"{"running":"0.3.0"}"#).unwrap();
        assert_eq!(s.running, v("0.3.0"));
        assert!(s.have.is_empty());
        assert_eq!(s.mode, UpdateMode::Manual);
        assert_eq!(s.wave, 0);
        assert_eq!(s.attempt, None);
        assert_eq!(s.wait_reason, None);

        // Without `running` it is not a relstat at all.
        assert!(serde_json::from_str::<NodeReleaseStatus>(r#"{"wave":1}"#).is_err());
        assert!(serde_json::from_str::<NodeReleaseStatus>(r#""legacy""#).is_err());

        // Optional fields are omitted when None; unknown ones are ignored.
        let bare = NodeReleaseStatus {
            running: v("0.3.0"),
            have: vec![],
            mode: UpdateMode::Manual,
            wave: 0,
            attempt: None,
            wait_reason: None,
        };
        let text = serde_json::to_string(&bare).unwrap();
        assert_eq!(text, r#"{"running":"0.3.0","have":[],"mode":"manual","wave":0}"#);
        let back: NodeReleaseStatus = serde_json::from_str(r#"{"running":"0.3.0","extra":true}"#).unwrap();
        assert_eq!(back, bare);

        let full = NodeReleaseStatus {
            running: v("0.3.0"),
            have: vec![v("0.3.0"), v("0.3.1")],
            mode: UpdateMode::Staged,
            wave: 2,
            attempt: Some(NodeAttempt {
                version: v("0.3.0"),
                outcome: AttemptOutcome::RolledBack,
            }),
            wait_reason: Some("жду волну 1".into()),
        };
        let text = serde_json::to_string(&full).unwrap();
        assert!(text.contains(r#""attempt":{"version":"0.3.0","outcome":"rolled-back"}"#), "{text}");
        assert!(text.contains(r#""wait_reason":"жду волну 1""#), "{text}");
        let back: NodeReleaseStatus = serde_json::from_str(&text).unwrap();
        assert_eq!(back, full);

        // relstat(): attempt from last_attempt; wait_reason only in
        // Waiting/Blocked and only when the reason is non-empty.
        let running = v("0.2.0");
        let mut st = in_state(Waiting);
        st.reason = "жду волну 0".into();
        st.last_attempt = Some(AttemptRecord {
            version: v("0.3.0"),
            outcome: AttemptOutcome::Failed,
            reason: "sha".into(),
            at: 1,
        });
        let rs = st.relstat(&running, vec![v("0.3.0")], UpdateMode::Auto, 1);
        assert_eq!(rs.running, running);
        assert_eq!(rs.have, vec![v("0.3.0")]);
        assert_eq!(rs.mode, UpdateMode::Auto);
        assert_eq!(rs.wave, 1);
        assert_eq!(
            rs.attempt,
            Some(NodeAttempt {
                version: v("0.3.0"),
                outcome: AttemptOutcome::Failed,
            })
        );
        assert_eq!(rs.wait_reason.as_deref(), Some("жду волну 0"));

        let mut st = in_state(Blocked);
        st.reason = "заблокировано: rolled-back на ноде 3".into();
        let rs_blocked = st.relstat(&running, vec![], UpdateMode::Staged, 2);
        assert_eq!(rs_blocked.mode, UpdateMode::Staged);
        assert_eq!(rs_blocked.wave, 2);
        assert_eq!(
            rs_blocked.wait_reason.as_deref(),
            Some("заблокировано: rolled-back на ноде 3")
        );

        for s in [Idle, Downloading, Staged, Pending, Healthy, RollingBack, RolledBack, Failed] {
            let mut st = in_state(s);
            st.reason = "причина".into();
            let rs = st.relstat(&running, vec![], UpdateMode::Auto, 0);
            assert_eq!(rs.wait_reason, None, "{s:?}");
        }
        let st = in_state(Waiting);
        assert_eq!(st.relstat(&running, vec![], UpdateMode::Auto, 0).wait_reason, None);
        assert_eq!(
            UpdateState::new(1).relstat(&running, vec![], UpdateMode::Auto, 0).attempt,
            None
        );

        // PeerRelstat::new is the reduced view the gate works on.
        let p = PeerRelstat::new("node-3", &rs);
        assert_eq!(p.node, "node-3");
        assert_eq!(p.wave, 1);
        assert_eq!(p.running, running);
        assert_eq!(p.attempt, rs.attempt.clone());
    }

    /// Stage 8a: the own status for the gossip — running = THIS binary,
    /// have = `releases/<v>/` newest first, mode/wave from the config,
    /// attempt/wait_reason from the state file (none = a fresh Idle).
    #[test]
    fn load_own_relstat_reports_running_have_mode_wave() {
        let dir = std::env::temp_dir().join(format!("em-release-own-relstat-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(RELEASES_DIRNAME).join("0.3.0")).unwrap();
        std::fs::create_dir_all(dir.join(RELEASES_DIRNAME).join("0.2.0")).unwrap();
        let cfg = UpdateConfig {
            mode: UpdateMode::Auto,
            wave: 2,
            ..UpdateConfig::default()
        };

        // no update-state.json: a fresh Idle, nothing attempted, no reason
        let rs = load_own_relstat(&dir, &cfg).unwrap();
        assert_eq!(rs.running, running_version().unwrap());
        assert_eq!(rs.running, semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap());
        assert_eq!(rs.have, vec![v("0.3.0"), v("0.2.0")], "newest first");
        assert_eq!(rs.mode, UpdateMode::Auto);
        assert_eq!(rs.wave, 2);
        assert_eq!(rs.attempt, None);
        assert_eq!(rs.wait_reason, None);

        // the state file's attempt and reason come through as they are
        let mut st = in_state(Waiting);
        st.reason = "жду волну 1".into();
        st.last_attempt = Some(AttemptRecord {
            version: v("0.3.0"),
            outcome: AttemptOutcome::RolledBack,
            reason: "health".into(),
            at: 1,
        });
        save_update_state(&dir, &st).unwrap();
        let rs = load_own_relstat(&dir, &cfg).unwrap();
        assert_eq!(rs.running, running_version().unwrap());
        assert_eq!(
            rs.attempt,
            Some(NodeAttempt {
                version: v("0.3.0"),
                outcome: AttemptOutcome::RolledBack,
            })
        );
        assert_eq!(rs.wait_reason.as_deref(), Some("жду волну 1"));
        assert_eq!(rs.have, vec![v("0.3.0"), v("0.2.0")]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave_zero_is_ready_unless_blocked_by_peer_attempt() {
        let target = v("0.3.0");
        let mut soak = SoakTracker::default();

        // No peers, no anchor: wave 0 does not care.
        let verdict = wave_gate(&gate(&target, 0, &[], &[], 1000, None), &mut soak);
        assert!(verdict.ready);
        assert_eq!(verdict.reason, "");

        // Somebody else's healthy attempt on the target is not a block.
        let peers = vec![peer("seed", 0, "0.3.0", Some(("0.3.0", AttemptOutcome::Healthy)))];
        let verdict = wave_gate(&gate(&target, 0, &[], &peers, 1000, None), &mut soak);
        assert!(verdict.ready);

        // failed / rolled-back on the target blocks even wave 0.
        for (outcome, word) in [
            (AttemptOutcome::Failed, "failed"),
            (AttemptOutcome::RolledBack, "rolled-back"),
        ] {
            let peers = vec![
                peer("a", 0, "0.3.0", Some(("0.3.0", AttemptOutcome::Healthy))),
                peer("node-3", 1, "0.2.0", Some(("0.3.0", outcome))),
            ];
            let verdict = wave_gate(&gate(&target, 0, &[], &peers, 1000, None), &mut soak);
            assert!(!verdict.ready, "{word}");
            assert_eq!(verdict.reason, format!("заблокировано: {word} на ноде node-3"));
        }

        // An attempt on another version does not block.
        let peers = vec![peer("node-3", 1, "0.2.0", Some(("0.2.9", AttemptOutcome::Failed)))];
        let verdict = wave_gate(&gate(&target, 0, &[], &peers, 1000, None), &mut soak);
        assert!(verdict.ready, "{}", verdict.reason);

        // A peer running the target without a healthy attempt blocks nobody.
        let peers = vec![peer("node-3", 0, "0.3.0", None)];
        let verdict = wave_gate(&gate(&target, 0, &[], &peers, 1000, None), &mut soak);
        assert!(verdict.ready);
    }

    #[test]
    fn wave_gate_own_blocked_list_blocks_target() {
        let target = v("0.3.0");
        let blocked = vec![v("0.3.0")];
        let mut soak = SoakTracker::default();

        let verdict = wave_gate(&gate(&target, 1, &blocked, &[], 1000, None), &mut soak);
        assert!(!verdict.ready);
        assert_eq!(
            verdict.reason,
            "заблокировано: 0.3.0 в локальном списке (release unblock 0.3.0)"
        );

        // Б overrides wave 0, the fallback and a healthy lower wave.
        let verdict = wave_gate(&gate(&target, 0, &blocked, &[], 1000, Some(0)), &mut soak);
        assert!(!verdict.ready);
        assert!(verdict.reason.starts_with("заблокировано"), "{}", verdict.reason);
        let verdict = wave_gate(&gate(&target, 9, &blocked, &[], 5000, Some(0)), &mut soak);
        assert!(!verdict.ready);
        let peers = vec![peer("seed", 0, "0.3.0", Some(("0.3.0", AttemptOutcome::Healthy)))];
        let mut soak = SoakTracker::default();
        let _ = wave_gate(&gate(&target, 1, &[], &peers, 0, Some(0)), &mut soak);
        let verdict = wave_gate(&gate(&target, 1, &blocked, &peers, 1000, Some(0)), &mut soak);
        assert!(!verdict.ready);
        assert!(verdict.reason.starts_with("заблокировано: 0.3.0 в локальном"), "{}", verdict.reason);

        // Another blocked version does not matter.
        let other = vec![v("0.3.1")];
        let verdict = wave_gate(&gate(&target, 1, &other, &[], 1000, None), &mut soak);
        assert!(verdict.ready, "{}", verdict.reason);
    }

    #[test]
    fn wave_gate_passes_after_soak_of_lower_wave_healthy() {
        let target = v("0.3.0");
        let peers = vec![peer("seed", 0, "0.3.0", Some(("0.3.0", AttemptOutcome::Healthy)))];
        let mut soak = SoakTracker::default();

        // The first observation starts the timer.
        let first = wave_gate(&gate(&target, 1, &[], &peers, 0, Some(0)), &mut soak);
        assert!(!first.ready);
        assert_eq!(first.reason, "жду волну 0: healthy 0 с из 300 с");

        // 299 s: not yet.
        let at_299 = wave_gate(&gate(&target, 1, &[], &peers, 299, Some(0)), &mut soak);
        assert!(!at_299.ready);
        assert_eq!(at_299.reason, "жду волну 0: healthy 299 с из 300 с");

        // 300 s: go, with an empty reason (the fallback did not do it).
        let at_300 = wave_gate(&gate(&target, 1, &[], &peers, 300, Some(0)), &mut soak);
        assert!(at_300.ready, "{}", at_300.reason);
        assert_eq!(at_300.reason, "");

        // With a lower wave visible the fallback never fires, even late.
        let late = wave_gate(&gate(&target, 1, &[], &peers, 10_000, Some(0)), &mut soak);
        assert!(late.ready);
        assert_eq!(late.reason, "");
    }

    #[test]
    fn soak_timer_pauses_when_node_disappears() {
        let mut soak = SoakTracker::default();
        assert_eq!(soak.elapsed_secs(0), 0);

        // t = 0..100: a healthy lower-wave node is visible.
        soak.observe(0, true, true);
        assert_eq!(soak.elapsed_secs(100), 100);

        // It disappears from gossip: the stretch is banked, the timer pauses.
        soak.observe(100, false, false);
        assert_eq!(soak.elapsed_secs(100), 100);
        assert_eq!(soak.elapsed_secs(200), 100);
        assert_eq!(soak.elapsed_secs(1000), 100);
        // Pausing again while paused changes nothing.
        soak.observe(1000, false, false);
        assert_eq!(soak.elapsed_secs(2000), 100);

        // It is back healthy: the timer resumes on top of the banked time.
        soak.observe(1000, true, true);
        assert_eq!(soak.elapsed_secs(1100), 200);
        assert_eq!(soak.elapsed_secs(1200), 300);

        // Through the gate: the banked stretch counts, the gap does not.
        let target = v("0.3.0");
        let healthy = vec![peer("seed", 0, "0.3.0", Some(("0.3.0", AttemptOutcome::Healthy)))];
        let empty: Vec<PeerRelstat> = vec![];
        let mut soak = SoakTracker::default();
        let _ = wave_gate(&gate(&target, 1, &[], &healthy, 0, Some(0)), &mut soak);
        let _ = wave_gate(&gate(&target, 1, &[], &healthy, 200, Some(0)), &mut soak);
        // Gone at 210: the 210 s stretch is banked, the timer pauses.
        let gone = wave_gate(&gate(&target, 1, &[], &empty, 210, Some(0)), &mut soak);
        assert!(!gone.ready);
        assert_eq!(gone.reason, "жду: нод младшей волны не видно, fallback через 990 с");
        let still_gone = wave_gate(&gate(&target, 1, &[], &empty, 900, Some(0)), &mut soak);
        assert!(!still_gone.ready);
        assert_eq!(still_gone.reason, "жду: нод младшей волны не видно, fallback через 300 с");
        // Back at 900: 210 banked, 90 more seconds are needed.
        let back = wave_gate(&gate(&target, 1, &[], &healthy, 900, Some(0)), &mut soak);
        assert!(!back.ready);
        assert_eq!(back.reason, "жду волну 0: healthy 210 с из 300 с");
        let almost = wave_gate(&gate(&target, 1, &[], &healthy, 989, Some(0)), &mut soak);
        assert!(!almost.ready);
        assert_eq!(almost.reason, "жду волну 0: healthy 299 с из 300 с");
        let done = wave_gate(&gate(&target, 1, &[], &healthy, 990, Some(0)), &mut soak);
        assert!(done.ready, "{}", done.reason);
        assert_eq!(done.reason, "");
    }

    #[test]
    fn soak_timer_resets_when_node_stops_being_healthy() {
        let mut soak = SoakTracker::default();
        soak.observe(0, true, true);
        soak.observe(100, true, true);
        assert_eq!(soak.elapsed_secs(100), 100);

        // Still visible, no longer healthy on the target: everything is
        // forgotten — the running stretch and the banked one.
        soak.observe(100, true, false);
        assert_eq!(soak.elapsed_secs(100), 0);
        assert_eq!(soak.elapsed_secs(200), 0);
        // Resetting again is harmless.
        soak.observe(200, true, false);
        assert_eq!(soak.elapsed_secs(300), 0);

        // Healthy again: a fresh stretch from zero, and it survives a pause.
        soak.observe(300, true, true);
        assert_eq!(soak.elapsed_secs(350), 50);
        soak.observe(350, false, false);
        assert_eq!(soak.elapsed_secs(10_000), 50);
        soak.observe(10_000, true, true);
        assert_eq!(soak.elapsed_secs(10_050), 100);
        // ...but not a reset.
        soak.observe(10_050, true, false);
        assert_eq!(soak.elapsed_secs(20_000), 0);

        // A clock that jumps backwards never underflows.
        soak.observe(5, true, true);
        soak.observe(3, false, false);
        assert_eq!(soak.elapsed_secs(100), 0);
    }

    #[test]
    fn wave_gate_fallback_when_no_lower_wave_visible() {
        let target = v("0.3.0");
        // A same-wave peer, healthy on the target: still no lower wave.
        let peers = vec![peer("same", 2, "0.3.0", Some(("0.3.0", AttemptOutcome::Healthy)))];
        let mut soak = SoakTracker::default();

        let at_1199 = wave_gate(&gate(&target, 2, &[], &peers, 1199, Some(0)), &mut soak);
        assert!(!at_1199.ready);
        assert_eq!(at_1199.reason, "жду: нод младшей волны не видно, fallback через 1 с");

        let at_1200 = wave_gate(&gate(&target, 2, &[], &peers, 1200, Some(0)), &mut soak);
        assert!(at_1200.ready, "{}", at_1200.reason);
        assert_eq!(at_1200.reason, "fallback: нод младшей волны не видно, прошло 1200 с");

        // Measured from target_seen_at, not from the epoch.
        let later = wave_gate(&gate(&target, 2, &[], &peers, 5000, Some(4000)), &mut soak);
        assert!(!later.ready);
        assert_eq!(later.reason, "жду: нод младшей волны не видно, fallback через 200 с");

        // No anchor: wait forever, and say so.
        let no_anchor = wave_gate(&gate(&target, 2, &[], &peers, 10_000, None), &mut soak);
        assert!(!no_anchor.ready);
        assert_eq!(
            no_anchor.reason,
            "жду: нод младшей волны не видно, время появления манифеста неизвестно"
        );

        // An empty mesh works the same way (the default wave = 9 deadlock).
        let empty: Vec<PeerRelstat> = vec![];
        let verdict = wave_gate(&gate(&target, 9, &[], &empty, 1200, Some(0)), &mut soak);
        assert!(verdict.ready, "{}", verdict.reason);
        assert!(verdict.reason.starts_with("fallback"), "{}", verdict.reason);
    }

    #[test]
    fn wave_gate_waits_with_reason() {
        let target = v("0.3.0");
        let same_wave = peer("same", 1, "0.3.0", Some(("0.3.0", AttemptOutcome::Healthy)));
        let peers = vec![same_wave.clone()];
        let mut soak = SoakTracker::default();

        // A healthy peer of MY wave does not open the gate: no lower wave is
        // visible, so only the fallback could.
        let verdict = wave_gate(&gate(&target, 1, &[], &peers, 60, Some(0)), &mut soak);
        assert!(!verdict.ready, "{}", verdict.reason);
        assert!(verdict.reason.contains("fallback через"), "{}", verdict.reason);
        assert_eq!(verdict.reason, "жду: нод младшей волны не видно, fallback через 1140 с");

        // A lower wave is visible, but nobody there is healthy on the target.
        let lower_running = peer("seed", 0, "0.3.0", None);
        let lower_other = peer("old", 0, "0.2.0", None);
        let peers = vec![same_wave.clone(), lower_running, lower_other];
        let verdict = wave_gate(&gate(&target, 1, &[], &peers, 60, Some(0)), &mut soak);
        assert!(!verdict.ready);
        assert_eq!(verdict.reason, "жду волну 0: нет здоровых на 0.3.0");

        // A healthy attempt on another version is not "healthy on the target".
        let lower_other_ok = peer("old", 0, "0.2.0", Some(("0.2.0", AttemptOutcome::Healthy)));
        let lower_running = peer("seed", 0, "0.3.0", None);
        let peers = vec![same_wave.clone(), lower_running, lower_other_ok];
        let verdict = wave_gate(&gate(&target, 1, &[], &peers, 60, Some(0)), &mut soak);
        assert!(!verdict.ready);
        assert_eq!(verdict.reason, "жду волну 0: нет здоровых на 0.3.0");

        // Now one is healthy: the soak runs from this very moment.
        let seed = peer("seed", 0, "0.3.0", Some(("0.3.0", AttemptOutcome::Healthy)));
        let peers = vec![same_wave, seed];
        let verdict = wave_gate(&gate(&target, 1, &[], &peers, 60, Some(0)), &mut soak);
        assert!(!verdict.ready);
        assert!(verdict.reason.contains("жду волну"), "{}", verdict.reason);
        assert_eq!(verdict.reason, "жду волну 0: healthy 0 с из 300 с");
        let verdict = wave_gate(&gate(&target, 1, &[], &peers, 120, Some(0)), &mut soak);
        assert!(!verdict.ready);
        assert_eq!(verdict.reason, "жду волну 0: healthy 60 с из 300 с");

        // The wave named is the smallest visible one below mine.
        let peers = vec![
            peer("wave1", 1, "0.3.0", Some(("0.3.0", AttemptOutcome::Healthy))),
            peer("wave0", 0, "0.3.0", Some(("0.3.0", AttemptOutcome::Healthy))),
            peer("wave3", 3, "0.3.0", None),
        ];
        let mut soak = SoakTracker::default();
        let verdict = wave_gate(&gate(&target, 2, &[], &peers, 60, Some(0)), &mut soak);
        assert!(!verdict.ready);
        assert_eq!(verdict.reason, "жду волну 0: healthy 0 с из 300 с");
    }

    // КОНЕЦ БЛОКА ТЕСТОВ 6a
}

// ===========================================================================
// Stage 6b-1 tests: state/marker I/O and transition effects.
// ===========================================================================

#[cfg(test)]
mod effects_tests {
    use super::*;

    /// Fresh `<tmp>/em-effects-<name>-<pid>`; the test removes it at the end.
    fn tmpdir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("em-effects-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn v(s: &str) -> semver::Version {
        semver::Version::parse(s).unwrap()
    }

    /// The temp file [`write_text_atomic`] uses for `path`.
    fn tmp_of(path: &Path) -> PathBuf {
        PathBuf::from(format!("{}.tmp", path.display()))
    }

    /// `dir/releases/<v>/echoeye` with any body — `switch_current` checks
    /// the directory, not the file.
    fn staged_release(dir: &Path, version: &str) -> semver::Version {
        let file = dir.join(RELEASES_DIRNAME).join(version).join(RELEASE_BIN_DEFAULT);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"binary").unwrap();
        v(version)
    }

    /// 0.2.0 installed, then 0.3.0 (`previous` = 0.2.0), both markers on
    /// disk — the picture while the candidate runs its gate.
    /// Returns (0.2.0, 0.3.0).
    fn candidate_on_disk(dir: &Path) -> (semver::Version, semver::Version) {
        let old = staged_release(dir, "0.2.0");
        let new = staged_release(dir, "0.3.0");
        switch_current(dir, &old).unwrap();
        switch_current(dir, &new).unwrap();
        write_pending_marker(dir, &new).unwrap();
        std::fs::write(attempt_marker_path(dir), b"1\n").unwrap();
        (old, new)
    }

    /// The unit is known: the restart can be requested.
    fn auto() -> RestartEnv {
        RestartEnv::from_opt(Some("echoeye.service".into()))
    }

    /// A `Pending` document for `new`, as `update_step` would return it.
    fn pending_state(new: &semver::Version, old: Option<semver::Version>, now: u64) -> UpdateState {
        let mut next = UpdateState::new(now);
        next.state = ReleaseState::Pending;
        next.target = Some(new.clone());
        next.pending = Some(PendingMarker {
            version: new.clone(),
            since: now,
        });
        next.previous = old;
        next
    }

    // ---------- 1–6: update-state.json and the two markers ----------

    #[test]
    fn update_state_roundtrip_leaves_no_tmp_file() {
        let dir = tmpdir("state_roundtrip");
        let mut st = UpdateState::new(11);
        st.state = ReleaseState::Pending;
        st.target = Some(v("0.3.0"));
        st.pending = Some(PendingMarker {
            version: v("0.3.0"),
            since: 11,
        });
        st.previous = Some(v("0.2.0"));
        st.reason = "кандидат: жду гейт".into();

        save_update_state(&dir, &st).unwrap();
        assert_eq!(load_update_state(&dir).unwrap(), st);
        assert!(update_state_path(&dir).is_file());
        assert!(!tmp_of(&update_state_path(&dir)).exists());

        // Over an existing file the temp is renamed away as well.
        st.state = ReleaseState::Healthy;
        save_update_state(&dir, &st).unwrap();
        assert_eq!(load_update_state(&dir).unwrap(), st);
        assert!(!tmp_of(&update_state_path(&dir)).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn load_update_state_missing_file_is_fresh() {
        let dir = tmpdir("state_missing");
        let st = load_update_state(&dir).unwrap();
        assert_eq!(st.state, ReleaseState::Idle);
        assert!(st.blocked.is_empty());
        assert!(st.pending.is_none());
        assert!(st.previous.is_none());
        assert_eq!(st, UpdateState::new(0));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn load_update_state_corrupt_file_is_error() {
        let dir = tmpdir("state_corrupt");
        std::fs::write(update_state_path(&dir), b"{not json").unwrap();
        let err = load_update_state(&dir).unwrap_err();
        assert!(format!("{err:#}").contains("update-state.json"), "{err:#}");
        // Valid JSON of the wrong shape: still an error, not a guessed state.
        std::fs::write(update_state_path(&dir), br#"{"state": 42}"#).unwrap();
        assert!(load_update_state(&dir).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn pending_marker_write_read_clear_roundtrip() {
        let dir = tmpdir("pending_roundtrip");
        assert_eq!(read_pending_marker(&dir).unwrap(), None);
        std::fs::create_dir_all(dir.join(RELEASES_DIRNAME)).unwrap();
        let target = v("0.3.0");
        write_pending_marker(&dir, &target).unwrap();
        assert_eq!(read_pending_marker(&dir).unwrap(), Some(target));
        let text = std::fs::read_to_string(pending_marker_path(&dir)).unwrap();
        assert_eq!(text, "0.3.0\n");
        assert!(!tmp_of(&pending_marker_path(&dir)).exists());

        clear_pending_marker(&dir).unwrap();
        assert!(!pending_marker_path(&dir).exists());
        assert_eq!(read_pending_marker(&dir).unwrap(), None);

        // Not a version: an error, never a guessed candidate.
        std::fs::write(pending_marker_path(&dir), b"0.3.x\n").unwrap();
        let err = read_pending_marker(&dir).unwrap_err();
        assert!(format!("{err:#}").contains(".pending"), "{err:#}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn clear_pending_marker_without_file_is_ok() {
        let dir = tmpdir("pending_clear_missing");
        // Not even a releases/ directory yet.
        clear_pending_marker(&dir).unwrap();
        std::fs::create_dir_all(dir.join(RELEASES_DIRNAME)).unwrap();
        clear_pending_marker(&dir).unwrap();
        assert!(!pending_marker_path(&dir).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn attempt_marker_read_absent_zero_garbage_error() {
        let dir = tmpdir("attempt_marker");
        std::fs::create_dir_all(dir.join(RELEASES_DIRNAME)).unwrap();
        assert_eq!(read_attempt(&dir).unwrap(), 0);

        std::fs::write(attempt_marker_path(&dir), b"7\n").unwrap();
        assert_eq!(read_attempt(&dir).unwrap(), 7);
        std::fs::write(attempt_marker_path(&dir), "5").unwrap();
        assert_eq!(read_attempt(&dir).unwrap(), 5);
        std::fs::write(attempt_marker_path(&dir), b"x").unwrap();
        let err = read_attempt(&dir).unwrap_err();
        assert!(format!("{err:#}").contains(".attempt"), "{err:#}");

        clear_attempt_marker(&dir).unwrap();
        assert!(!attempt_marker_path(&dir).exists());
        assert_eq!(read_attempt(&dir).unwrap(), 0);
        // Deleting what is already gone is fine.
        clear_attempt_marker(&dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // ---------- 7–12: effects of the three transitions ----------

    #[test]
    fn effects_enter_pending_writes_state_markers_and_switches_current() {
        let dir = tmpdir("enter_pending");
        let (old, new) = candidate_on_disk(&dir);
        let next = pending_state(&new, Some(old.clone()), 20);

        let action = effects_enter_pending(&dir, &next, &auto()).unwrap();
        assert_eq!(
            action,
            RestartAction::Requested {
                unit: "echoeye.service".into()
            }
        );

        assert_eq!(current_version(&dir).unwrap(), Some(new.clone()));
        assert_eq!(previous_version(&dir).unwrap(), Some(old));
        assert_eq!(read_pending_marker(&dir).unwrap(), Some(new.clone()));
        assert_eq!(load_update_state(&dir).unwrap(), next);
        // The old candidate's counter is gone: the new one starts from 0.
        assert!(!attempt_marker_path(&dir).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn effects_enter_pending_without_unit_returns_manual() {
        let dir = tmpdir("enter_pending_manual");
        let (_old, new) = candidate_on_disk(&dir);
        let next = pending_state(&new, None, 20);

        let env = RestartEnv::from_opt(Some(String::new()));
        assert_eq!(env.unit_name, None);
        assert!(!env.is_auto());
        assert_eq!(
            effects_enter_pending(&dir, &next, &env).unwrap(),
            RestartAction::Manual {
                command: "рестарт руками: current переведён на 0.3.0 (EM_UNIT_NAME не задан)".into()
            }
        );
        assert_eq!(current_version(&dir).unwrap(), Some(new));

        // Whitespace is "no unit" too; a real name is kept as is.
        assert!(!RestartEnv::from_opt(Some("   ".into())).is_auto());
        assert!(!RestartEnv::from_opt(None).is_auto());
        assert!(RestartEnv::from_opt(Some("echoeye.service".into())).is_auto());
        assert_eq!(RestartEnv::default(), RestartEnv::from_opt(None));
        assert_eq!(
            RestartEnv::from_env(),
            RestartEnv::from_opt(std::env::var("EM_UNIT_NAME").ok())
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn effects_enter_pending_missing_target_dir_changes_nothing() {
        let dir = tmpdir("enter_pending_no_target");
        let old = staged_release(&dir, "0.2.0");
        switch_current(&dir, &old).unwrap();
        let next = pending_state(&v("0.3.0"), Some(old.clone()), 20);

        let err = effects_enter_pending(&dir, &next, &auto()).unwrap_err();
        assert!(format!("{err:#}").contains("0.3.0"), "{err:#}");
        assert!(!update_state_path(&dir).exists());
        assert_eq!(read_pending_marker(&dir).unwrap(), None);
        assert_eq!(current_version(&dir).unwrap(), Some(old.clone()));
        assert_eq!(previous_version(&dir).unwrap(), None);

        // A wrong state or a missing marker is an Err before any I/O too.
        let mut bad = next.clone();
        bad.state = ReleaseState::Healthy;
        assert!(effects_enter_pending(&dir, &bad, &auto()).is_err());
        bad = next;
        bad.pending = None;
        assert!(effects_enter_pending(&dir, &bad, &auto()).is_err());
        assert!(!update_state_path(&dir).exists());
        assert_eq!(current_version(&dir).unwrap(), Some(old));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn effects_healthy_clears_markers_and_saves_state() {
        let dir = tmpdir("healthy");
        let (old, new) = candidate_on_disk(&dir);
        // A third release: within RELEASES_KEEP_DEFAULT, nothing to prune.
        staged_release(&dir, "0.1.0");

        let mut next = UpdateState::new(30);
        next.state = ReleaseState::Healthy;
        next.target = Some(new.clone());
        next.previous = Some(old.clone());
        next.last_attempt = Some(AttemptRecord {
            version: new.clone(),
            outcome: AttemptOutcome::Healthy,
            reason: String::new(),
            at: 30,
        });

        let fx = effects_healthy(&dir, &next).unwrap();
        assert!(fx.pruned.is_empty(), "{:?}", fx.pruned);
        assert_eq!(fx.prune_error, None);
        assert_eq!(load_update_state(&dir).unwrap(), next);
        assert!(!pending_marker_path(&dir).exists());
        assert!(!attempt_marker_path(&dir).exists());
        assert_eq!(current_version(&dir).unwrap(), Some(new));
        assert_eq!(release_dirs(&dir).unwrap().len(), 3);

        // Not Healthy: an Err.
        let bad = UpdateState::new(30);
        assert!(effects_healthy(&dir, &bad).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn effects_rolling_back_switches_current_to_previous() {
        let dir = tmpdir("rolling_back");
        let (old, new) = candidate_on_disk(&dir);
        let mut next = UpdateState::new(40);
        next.state = ReleaseState::RollingBack;
        next.target = Some(new.clone());
        next.previous = Some(old.clone());

        let action = effects_rolling_back(&dir, &next, &auto()).unwrap();
        assert_eq!(
            action,
            RestartAction::Requested {
                unit: "echoeye.service".into()
            }
        );
        assert_eq!(current_version(&dir).unwrap(), Some(old));
        // Stage 5 behaviour, kept on purpose: `previous` now names the
        // failed candidate.
        assert_eq!(previous_version(&dir).unwrap(), Some(new.clone()));
        assert_eq!(load_update_state(&dir).unwrap(), next);
        assert!(!pending_marker_path(&dir).exists());
        assert!(!attempt_marker_path(&dir).exists());
        std::fs::remove_dir_all(&dir).unwrap();

        // Without a unit: manual, the text names the non-zero exit.
        let dir2 = tmpdir("rolling_back_manual");
        let (old2, new2) = candidate_on_disk(&dir2);
        let mut next2 = UpdateState::new(40);
        next2.state = ReleaseState::RollingBack;
        next2.target = Some(new2);
        next2.previous = Some(old2.clone());
        assert_eq!(
            effects_rolling_back(&dir2, &next2, &RestartEnv::from_opt(None)).unwrap(),
            RestartAction::Manual {
                command: "выход с кодом ≠ 0: current возвращён на 0.2.0 (EM_UNIT_NAME не задан)".into()
            }
        );
        assert_eq!(current_version(&dir2).unwrap(), Some(old2));
        std::fs::remove_dir_all(&dir2).unwrap();
    }

    #[test]
    fn effects_rolling_back_without_previous_is_error() {
        let dir = tmpdir("rolling_back_no_previous");
        let (old, new) = candidate_on_disk(&dir);
        let mut next = UpdateState::new(40);
        next.state = ReleaseState::RollingBack;
        next.target = Some(new.clone());
        next.previous = None;
        assert!(effects_rolling_back(&dir, &next, &auto()).is_err());

        // Wrong state: an Err as well.
        next.previous = Some(old.clone());
        next.state = ReleaseState::Healthy;
        assert!(effects_rolling_back(&dir, &next, &auto()).is_err());

        // Previous named but not on disk: Err, and still nothing touched.
        next.state = ReleaseState::RollingBack;
        next.previous = Some(v("9.9.9"));
        assert!(effects_rolling_back(&dir, &next, &auto()).is_err());

        assert!(!update_state_path(&dir).exists());
        assert_eq!(current_version(&dir).unwrap(), Some(new));
        assert_eq!(previous_version(&dir).unwrap(), Some(old));
        assert_eq!(read_pending_marker(&dir).unwrap(), Some(v("0.3.0")));
        assert_eq!(read_attempt(&dir).unwrap(), 1);
        assert_eq!(release_dirs(&dir).unwrap().len(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

// ===========================================================================
// Stage 6b-1 tests: launcher.sh — run through bash in a temp directory
// against fake bash binaries; each test returns when bash is unavailable.
// ===========================================================================

#[cfg(test)]
mod launcher_tests {
    use super::*;
    use std::process::{Command, Output};

    /// Fresh `<tmp>/em-launcher-<name>-<pid>`; the test removes it at the end.
    fn tmpdir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("em-launcher-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn v(s: &str) -> semver::Version {
        semver::Version::parse(s).unwrap()
    }

    /// Whether bash can be run at all; without it the launcher tests return.
    fn has_bash() -> bool {
        !Command::new("bash").arg("--version").output().is_err()
    }

    /// The repo's launcher.sh copied next to the fake releases.
    fn install_launcher(dir: &Path) -> PathBuf {
        let script = dir.join("launcher.sh");
        std::fs::copy(concat!(env!("CARGO_MANIFEST_DIR"), "/launcher.sh"), &script).unwrap();
        script
    }

    /// `dir/releases/<v>/echoeye` — a bash script with `body`, mode 0755.
    /// `body` runs from the script's directory (the launcher cd's there), so
    /// `releases/...` is a valid relative path inside it.
    fn fake_binary(dir: &Path, version: &str, body: &str) -> semver::Version {
        let file = dir.join(RELEASES_DIRNAME).join(version).join(RELEASE_BIN_DEFAULT);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, format!("#!/usr/bin/env bash\n{body}\n")).unwrap();
        std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        v(version)
    }

    /// `launcher.sh run .` — the unit's command line — from `cwd`.
    fn run_from(cwd: &Path, script: &Path) -> Output {
        Command::new("bash")
            .arg(script)
            .args(["run", "."])
            .current_dir(cwd)
            .output()
            .unwrap()
    }

    /// `launcher.sh run .` from the node directory, as the unit does.
    fn run(dir: &Path, script: &Path) -> Output {
        run_from(dir, script)
    }

    fn stderr(out: &Output) -> String {
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    fn stdout(out: &Output) -> String {
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    #[test]
    fn launcher_normal_start_removes_attempt_counter() {
        if !has_bash() {
            return;
        }
        let dir = tmpdir("normal_start");
        let script = install_launcher(&dir);
        // The binary leaves a trace, so "it ran" is a fact.
        fake_binary(&dir, "0.2.0", "echo ran > ran.marker");
        switch_current(&dir, &v("0.2.0")).unwrap();
        std::fs::write(attempt_marker_path(&dir), "5\n").unwrap();

        let out = run(&dir, &script);
        assert!(out.status.success(), "{}", stderr(&out));
        assert!(dir.join("ran.marker").is_file());
        assert!(!attempt_marker_path(&dir).exists());
        assert_eq!(read_attempt(&dir).unwrap(), 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn launcher_candidate_start_increments_attempt_before_exec() {
        if !has_bash() {
            return;
        }
        let dir = tmpdir("candidate_start");
        let script = install_launcher(&dir);
        // Both binaries print the counter they were started under.
        fake_binary(&dir, "0.2.0", "cat releases/.attempt");
        fake_binary(&dir, "0.3.0", "cat releases/.attempt");
        switch_current(&dir, &v("0.2.0")).unwrap();
        switch_current(&dir, &v("0.3.0")).unwrap();
        write_pending_marker(&dir, &v("0.3.0")).unwrap();

        let first = run(&dir, &script);
        assert!(first.status.success(), "{}", stderr(&first));
        assert_eq!(stdout(&first), "1\n");
        assert_eq!(read_attempt(&dir).unwrap(), 1);
        // First attempt: current stays on the candidate.
        assert_eq!(current_version(&dir).unwrap(), Some(v("0.3.0")));

        let second = run(&dir, &script);
        assert!(second.status.success(), "{}", stderr(&second));
        assert_eq!(stdout(&second), "2\n");
        assert_eq!(read_attempt(&dir).unwrap(), 2);
        assert_eq!(read_pending_marker(&dir).unwrap(), Some(v("0.3.0")));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn launcher_second_attempt_switches_current_to_previous() {
        if !has_bash() {
            return;
        }
        let dir = tmpdir("second_attempt");
        let script = install_launcher(&dir);
        // The candidate crashes before main; the previous release is fine.
        fake_binary(&dir, "0.3.0", "echo candidate >> runs.log; exit 1");
        fake_binary(&dir, "0.2.0", "echo previous >> runs.log; exit 0");
        switch_current(&dir, &v("0.2.0")).unwrap();
        switch_current(&dir, &v("0.3.0")).unwrap();
        write_pending_marker(&dir, &v("0.3.0")).unwrap();

        let first = run(&dir, &script);
        assert_eq!(first.status.code(), Some(1), "{}", stderr(&first));
        assert_eq!(current_version(&dir).unwrap(), Some(v("0.3.0")));

        let second = run(&dir, &script);
        assert_eq!(second.status.code(), Some(0), "{}", stderr(&second));
        assert_eq!(current_version(&dir).unwrap(), Some(v("0.2.0")));
        assert_eq!(
            std::fs::read_to_string(dir.join("runs.log")).unwrap(),
            "candidate\nprevious\n"
        );
        // The markers stay: the daemon on the previous release takes them down.
        assert_eq!(read_pending_marker(&dir).unwrap(), Some(v("0.3.0")));
        assert_eq!(read_attempt(&dir).unwrap(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn launcher_stops_without_previous_on_second_attempt() {
        if !has_bash() {
            return;
        }
        let dir = tmpdir("no_previous");
        let script = install_launcher(&dir);
        fake_binary(&dir, "0.3.0", "echo candidate >> runs.log; exit 1");
        // `current` → 0.3.0 straight away: there is no previous link.
        switch_current(&dir, &v("0.3.0")).unwrap();
        assert_eq!(previous_version(&dir).unwrap(), None);
        write_pending_marker(&dir, &v("0.3.0")).unwrap();

        let first = run(&dir, &script);
        assert_eq!(first.status.code(), Some(1), "{}", stderr(&first));
        let second = run(&dir, &script);
        assert_ne!(second.status.code(), Some(0), "{second:?}");
        assert!(stderr(&second).contains("launcher:"), "{}", stderr(&second));
        // current untouched; the candidate ran once — on the first start.
        assert_eq!(current_version(&dir).unwrap(), Some(v("0.3.0")));
        assert_eq!(
            std::fs::read_to_string(dir.join("runs.log")).unwrap(),
            "candidate\n"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn launcher_stops_when_current_is_broken() {
        if !has_bash() {
            return;
        }
        let dir = tmpdir("no_current");
        let script = install_launcher(&dir);
        // A release on disk, but no `current` link. Had the binary run, it
        // would have left a trace.
        fake_binary(&dir, "0.2.0", "echo ran > ran.marker");

        let out = run(&dir, &script);
        assert_ne!(out.status.code(), Some(0), "{out:?}");
        assert!(stderr(&out).contains("launcher:"), "{}", stderr(&out));
        assert!(!dir.join("ran.marker").exists());

        // A dangling `current` is the same picture: nothing to exec.
        std::os::unix::fs::symlink(
            "9.9.9",
            dir.join(RELEASES_DIRNAME).join(RELEASE_CURRENT_LINK),
        )
        .unwrap();
        let out = run(&dir, &script);
        assert_ne!(out.status.code(), Some(0), "{out:?}");
        assert!(stderr(&out).contains("launcher:"), "{}", stderr(&out));
        assert!(!dir.join("ran.marker").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn launcher_passes_arguments_and_keeps_pid() {
        if !has_bash() {
            return;
        }
        let dir = tmpdir("args_pid");
        let script = install_launcher(&dir);
        // Arguments one per line, then the parent pid and the working directory.
        fake_binary(
            &dir,
            "0.2.0",
            "printf '%s\\n' \"$@\"; echo \"ppid=$PPID\"; echo \"pwd=$PWD\"",
        );
        switch_current(&dir, &v("0.2.0")).unwrap();

        // Started from elsewhere: the cwd must still be the script's directory.
        let out = run_from(&std::env::temp_dir(), &script);
        assert!(out.status.success(), "{}", stderr(&out));
        let lines: Vec<String> = stdout(&out).lines().map(str::to_string).collect();
        assert_eq!(lines[0], "run");
        assert_eq!(lines[1], ".");
        // exec, not a nested run: the binary's parent is this test process.
        assert_eq!(lines[2], format!("ppid={}", std::process::id()));
        assert_eq!(lines[3], format!("pwd={}", dir.canonicalize().unwrap().display()));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// Stage 6b-2, the daemon's start: [`start_update_with`] against the
/// markers and `update-state.json` (DECISIONS §3, rows «старт»).
#[cfg(test)]
mod start_tests {
    use super::*;

    /// Fresh `<tmp>/em-start-<name>-<pid>`; the test removes it at the end.
    fn tmpdir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("em-start-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn v(s: &str) -> semver::Version {
        semver::Version::parse(s).unwrap()
    }

    /// `dir/releases/<v>/echoeye` — what [`switch_current`] needs on disk.
    fn staged_release(dir: &Path, version: &str) -> semver::Version {
        let file = dir.join(RELEASES_DIRNAME).join(version).join(RELEASE_BIN_DEFAULT);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"binary").unwrap();
        v(version)
    }

    /// A `Pending` document as the daemon that switched `current` leaves
    /// behind: `target` and `pending` are `new`, `previous` is the old one.
    fn pending_document(
        new: &semver::Version,
        old: Option<semver::Version>,
        now: u64,
    ) -> UpdateState {
        let mut st = UpdateState::new(now);
        st.state = ReleaseState::Pending;
        st.target = Some(new.clone());
        st.pending = Some(PendingMarker {
            version: new.clone(),
            since: now,
        });
        st.previous = old;
        st
    }

    /// [`start_update_with`] is `async` for its callers' sake — nothing
    /// inside awaits — so a throwaway current-thread runtime polls it once.
    fn start(dir: &Path, env: &RestartEnv, running: &str, now: u64) -> Result<StartOutcome> {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(start_update_with(dir, env, &v(running), now))
    }

    fn saved(dir: &Path) -> UpdateState {
        load_update_state(dir).unwrap()
    }

    #[test]
    fn start_update_fresh_dir_is_idle_and_saves_state() {
        let dir = tmpdir("fresh");
        assert!(!update_state_path(&dir).exists());
        let out = start(&dir, &RestartEnv::default(), "0.2.0", 1000).unwrap();
        assert_eq!(out.state, UpdateState::new(1000));
        assert!(!out.candidate);
        assert!(update_state_path(&dir).is_file());
        assert_eq!(saved(&dir), out.state);
        assert!(!pending_marker_path(&dir).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn start_update_own_marker_keeps_candidate_pending() {
        let dir = tmpdir("own-marker");
        let old = staged_release(&dir, "0.2.0");
        let new = staged_release(&dir, "0.3.0");
        switch_current(&dir, &old).unwrap();
        switch_current(&dir, &new).unwrap();
        save_update_state(&dir, &pending_document(&new, Some(old), 900)).unwrap();
        write_pending_marker(&dir, &new).unwrap();
        std::fs::write(attempt_marker_path(&dir), b"1\n").unwrap();

        let out = start(&dir, &RestartEnv::default(), "0.3.0", 1000).unwrap();
        assert!(out.candidate);
        assert_eq!(out.state.state, ReleaseState::Pending);
        assert_eq!(
            out.state.pending.as_ref().map(|p| p.version.clone()),
            Some(new.clone())
        );
        assert_eq!(read_pending_marker(&dir).unwrap(), Some(new.clone()));
        assert_eq!(read_attempt(&dir).unwrap(), 1);
        assert_eq!(saved(&dir), out.state);
        assert_eq!(out.state.updated_at, 1000);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn start_update_foreign_marker_is_rolled_back_and_clears_markers() {
        let dir = tmpdir("foreign-marker");
        let running = staged_release(&dir, "0.2.0");
        switch_current(&dir, &running).unwrap();
        let foreign = v("9.9.9");
        save_update_state(&dir, &pending_document(&foreign, Some(running.clone()), 900)).unwrap();
        write_pending_marker(&dir, &foreign).unwrap();
        std::fs::write(attempt_marker_path(&dir), b"2\n").unwrap();

        let out = start(&dir, &RestartEnv::default(), "0.2.0", 1000).unwrap();
        assert!(!out.candidate);
        assert_eq!(out.state.state, ReleaseState::RolledBack);
        assert!(out.state.blocked.contains(&foreign));
        assert!(out.state.pending.is_none());
        assert_eq!(
            out.state.last_attempt.as_ref().map(|a| a.version.clone()),
            Some(foreign.clone())
        );
        assert_eq!(
            out.state.last_attempt.as_ref().map(|a| a.outcome),
            Some(AttemptOutcome::RolledBack)
        );
        assert!(!pending_marker_path(&dir).exists());
        assert!(!attempt_marker_path(&dir).exists());
        assert_eq!(read_pending_marker(&dir).unwrap(), None);
        assert_eq!(read_attempt(&dir).unwrap(), 0);
        assert_eq!(saved(&dir).state, ReleaseState::RolledBack);
        let text = std::fs::read_to_string(update_state_path(&dir)).unwrap();
        assert!(text.contains("\"rolled-back\""), "{text}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn start_update_after_rolling_back_completes_without_marker() {
        let dir = tmpdir("rolling-back");
        let old = staged_release(&dir, "0.2.0");
        let new = staged_release(&dir, "0.3.0");
        switch_current(&dir, &old).unwrap();
        switch_current(&dir, &new).unwrap();
        // What the failed candidate wrote before it went down: `rolling-back`,
        // `pending` already null, `last_attempt` recorded. The launcher then
        // put `current` back; no marker is left to remove.
        switch_current(&dir, &old).unwrap();
        let mut st = UpdateState::new(900);
        st.state = ReleaseState::RollingBack;
        st.target = Some(new.clone());
        st.previous = Some(old.clone());
        st.last_attempt = Some(AttemptRecord {
            version: new.clone(),
            outcome: AttemptOutcome::RolledBack,
            reason: "health-гейт не пройден".into(),
            at: 900,
        });
        save_update_state(&dir, &st).unwrap();
        assert!(read_pending_marker(&dir).unwrap().is_none());

        let out = start(&dir, &RestartEnv::default(), "0.2.0", 1000).unwrap();
        assert!(!out.candidate);
        assert_eq!(out.state.state, ReleaseState::RolledBack);
        assert!(out.state.pending.is_none());
        assert_eq!(out.state.target, Some(new.clone()));
        assert_eq!(
            out.state.last_attempt.as_ref().map(|a| a.version.clone()),
            Some(new.clone())
        );
        assert!(!pending_marker_path(&dir).exists());
        assert!(!attempt_marker_path(&dir).exists());
        assert_eq!(saved(&dir), out.state);
        assert_eq!(out.state.updated_at, 1000);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn start_update_corrupt_state_file_is_error() {
        let dir = tmpdir("corrupt");
        std::fs::write(update_state_path(&dir), b"{not json").unwrap();
        let err = start(&dir, &RestartEnv::default(), "0.2.0", 1000).unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains("update-state.json"), "{text}");
        // Nothing was written over the broken file.
        assert_eq!(std::fs::read(update_state_path(&dir)).unwrap(), b"{not json");
        assert!(!pending_marker_path(&dir).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// Stage 6b-2, the health gate: [`run_health_gate`] against a fake
/// `/api/health`, [`run_detached`] on stock binaries, and [`finish_gate`]
/// on a temp dir. No unit manager is touched anywhere.
#[cfg(test)]
mod gate_tests {
    use super::*;
    use crate::config::{NetworkConfig, NodeEntry};
    use crate::transport::NodeClient;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    /// What the daemon's `/api/health` answers for a 0.3.0 candidate.
    const OK: &str = r#"{"status":"ok","version":"0.3.0","node":"node-1"}"#;

    fn v(s: &str) -> semver::Version {
        semver::Version::parse(s).unwrap()
    }

    /// Fake `/api/health` on 127.0.0.1:0 (the cli.rs `spawn_fake_ntfy`
    /// pattern): answers `code` with `body` verbatim. Returns `host:port`.
    async fn spawn_fake_health(code: u16, body: &'static str) -> String {
        let routes = axum::Router::new().route(
            "/api/health",
            axum::routing::get(move || async move {
                (axum::http::StatusCode::from_u16(code).unwrap(), body)
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
        format!("127.0.0.1:{}", addr.port())
    }

    /// Gate options for a fake listener: a short window, no alive minimum,
    /// a fast poll, no gossip item — a test overrides what it needs.
    fn opts(listen_addr: String) -> GateOptions {
        let mut o = GateOptions::new(listen_addr);
        o.health_secs = 2;
        o.alive_secs = 0;
        o.poll_ms = 20;
        o
    }

    /// A client like the daemon's: any secret, self id 1.
    fn client() -> NodeClient {
        NodeClient::new("test-secret".into(), 1)
    }

    #[tokio::test]
    async fn health_gate_passes_on_matching_version() {
        let addr = spawn_fake_health(200, OK).await;
        let o = opts(addr);
        assert_eq!(
            (o.health_secs, o.alive_secs, o.poll_ms),
            (2, 0, 20)
        );
        let defaults = GateOptions::new("127.0.0.1:7000".to_string());
        assert_eq!(
            (defaults.health_secs, defaults.alive_secs, defaults.poll_ms),
            (HEALTH_GATE_SECS, HEALTH_ALIVE_SECS, GATE_POLL_MS)
        );
        assert!(defaults.gossip.is_none());
        let verdict = run_health_gate(&client(), &o, &v("0.3.0"), Instant::now()).await;
        assert!(verdict.passed, "{}", verdict.reason);
        assert_eq!(verdict.reason, "");
    }

    #[tokio::test]
    async fn health_gate_fails_on_wrong_version() {
        let addr = spawn_fake_health(200, r#"{"status":"ok","version":"0.2.0"}"#).await;
        let mut o = opts(addr);
        // One poll is all the window allows: the answer is already final.
        o.health_secs = 0;
        let verdict = run_health_gate(&client(), &o, &v("0.3.0"), Instant::now()).await;
        assert!(!verdict.passed);
        assert!(verdict.reason.contains("0.2.0"), "{}", verdict.reason);
        assert!(verdict.reason.contains("0.3.0"), "{}", verdict.reason);
        assert!(verdict.reason.contains("version"), "{}", verdict.reason);
    }

    #[tokio::test]
    async fn health_gate_fails_when_health_is_down() {
        let pending = v("0.3.0");

        // 500 with a JSON body that does not claim ok.
        let addr = spawn_fake_health(500, r#"{"status":"error","version":"0.3.0"}"#).await;
        let mut o = opts(addr);
        o.health_secs = 0;
        let verdict = run_health_gate(&client(), &o, &pending, Instant::now()).await;
        assert!(!verdict.passed);
        assert!(verdict.reason.contains("status"), "{}", verdict.reason);

        // 500 with a body that is not JSON: the parse fails, same outcome.
        let addr = spawn_fake_health(500, "internal error").await;
        let mut o = opts(addr);
        o.health_secs = 0;
        let verdict = run_health_gate(&client(), &o, &pending, Instant::now()).await;
        assert!(!verdict.passed);
        assert!(verdict.reason.contains("нет ответа"), "{}", verdict.reason);

        // Nothing listening: connection refused.
        let port = {
            let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap().port()
        };
        let mut o = opts(format!("127.0.0.1:{port}"));
        o.health_secs = 0;
        let verdict = run_health_gate(&client(), &o, &pending, Instant::now()).await;
        assert!(!verdict.passed);
        assert!(verdict.reason.contains("нет ответа"), "{}", verdict.reason);
        assert!(verdict.reason.contains("/api/health"), "{}", verdict.reason);
    }

    #[tokio::test]
    async fn health_gate_requires_one_successful_gossip_round() {
        let addr = spawn_fake_health(200, OK).await;
        let pending = v("0.3.0");
        let flag = Arc::new(AtomicBool::new(false));
        let probe: GossipProbe = {
            let flag = flag.clone();
            Arc::new(move || flag.load(Ordering::Relaxed))
        };

        // No round while the window runs: not passed, and the reason names
        // gossip — the local item was fine.
        let mut o = opts(addr.clone());
        o.health_secs = 0;
        o.gossip = Some(probe.clone());
        let verdict = run_health_gate(&client(), &o, &pending, Instant::now()).await;
        assert!(!verdict.passed);
        assert!(verdict.reason.contains("gossip"), "{}", verdict.reason);
        assert!(!verdict.reason.contains("/api/health"), "{}", verdict.reason);

        // A round lands mid-window: passed.
        let mut o = opts(addr);
        o.health_secs = 2;
        o.gossip = Some(probe);
        let started_at = Instant::now();
        let flip = flag.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            flip.store(true, Ordering::Relaxed);
        });
        let verdict = run_health_gate(&client(), &o, &pending, started_at).await;
        assert!(verdict.passed, "{}", verdict.reason);
        assert!(
            started_at.elapsed() >= Duration::from_millis(150),
            "{:?}",
            started_at.elapsed()
        );
    }

    #[tokio::test]
    async fn health_gate_waits_alive_secs() {
        let addr = spawn_fake_health(200, OK).await;
        let mut o = opts(addr);
        o.health_secs = 2;
        o.alive_secs = 1;
        let started_at = Instant::now();
        let verdict = run_health_gate(&client(), &o, &v("0.3.0"), started_at).await;
        assert!(verdict.passed, "{}", verdict.reason);
        assert!(
            started_at.elapsed() >= Duration::from_secs(1),
            "{:?}",
            started_at.elapsed()
        );

        // A window shorter than the alive minimum can never pass: the
        // reason says what was missing.
        let addr = spawn_fake_health(200, OK).await;
        let mut o = opts(addr);
        o.health_secs = 1;
        o.alive_secs = 2;
        let verdict = run_health_gate(&client(), &o, &v("0.3.0"), Instant::now()).await;
        assert!(!verdict.passed);
        assert!(verdict.reason.contains("нужно 2"), "{}", verdict.reason);
    }

    #[tokio::test]
    async fn health_gate_waits_for_listener_to_come_up() {
        // Reserve a port, give it back, bring the listener up on it 300 ms
        // into the gate: the first polls get connection refused.
        let port = {
            let reserve = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            reserve.local_addr().unwrap().port()
        };
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
                .await
                .unwrap();
            let routes = axum::Router::new().route("/api/health", axum::routing::get(|| async { OK }));
            axum::serve(listener, routes).await.unwrap();
        });
        let mut o = opts(format!("127.0.0.1:{port}"));
        o.health_secs = 2;
        let started_at = Instant::now();
        let verdict = run_health_gate(&client(), &o, &v("0.3.0"), started_at).await;
        assert!(verdict.passed, "{}", verdict.reason);
        assert!(
            started_at.elapsed() >= Duration::from_millis(300),
            "{:?}",
            started_at.elapsed()
        );
    }

    #[tokio::test]
    async fn health_gate_skips_gossip_without_dialable_peers() {
        let addr = spawn_fake_health(200, OK).await;
        let mut o = opts(addr);
        o.health_secs = 2;
        o.gossip = None;
        let verdict = run_health_gate(&client(), &o, &v("0.3.0"), Instant::now()).await;
        assert!(verdict.passed, "{}", verdict.reason);

        // The predicate behind the skip — the filter `gossip_round` uses.
        let mut cfg = NetworkConfig::bootstrap("test-secret".into(), "node-1".into());
        assert!(
            !crate::transport::has_dialable_peers(&cfg),
            "a lone node has nobody to dial"
        );
        cfg.nodes.push(NodeEntry {
            id: 2,
            name: "node-2".into(),
            public_key: None,
            address: None,
            ssh: None,
        });
        assert!(
            !crate::transport::has_dialable_peers(&cfg),
            "a peer without an address or an ssh dial is not dialable"
        );
        cfg.nodes[1].address = Some("10.0.0.2:7000".into());
        assert!(crate::transport::has_dialable_peers(&cfg));
        // Self never counts.
        cfg.nodes[0].address = Some("127.0.0.1:7000".into());
        cfg.nodes[1].address = None;
        assert!(
            !crate::transport::has_dialable_peers(&cfg),
            "self must not count as a peer"
        );
        cfg.nodes[1].address = Some("10.0.0.2:7000".into());
        // The gossip counter behind the probe: zero from the constructor.
        let state = crate::transport::NodeState::new(cfg);
        assert_eq!(state.gossip_ok_rounds.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn run_detached_true_ok_false_err_sleep_timeout() {
        run_detached("/bin/true", &[], 5).await.unwrap();

        let err = run_detached("/bin/false", &[], 5).await.unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains("/bin/false"), "{text}");
        assert!(text.contains("exit code 1"), "{text}");

        // A program outliving the limit is killed and reported as a timeout.
        let started_at = Instant::now();
        let err = run_detached("sleep", &["10"], 1).await.unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains("sleep 10"), "{text}");
        assert!(text.contains("timed out"), "{text}");
        assert!(started_at.elapsed() < Duration::from_secs(5), "{:?}", started_at.elapsed());

        // A program that cannot start at all.
        let err = run_detached("/nonexistent/echoeye-no-such-binary", &[], 1)
            .await
            .unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains("/nonexistent/echoeye-no-such-binary"), "{text}");
    }

    /// Fresh `<tmp>/em-gate-<name>-<pid>`; the test removes it at the end.
    fn tmpdir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("em-gate-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// `dir/releases/<v>/echoeye` — what [`switch_current`] needs on disk.
    fn staged_release(dir: &Path, version: &str) -> semver::Version {
        let file = dir.join(RELEASES_DIRNAME).join(version).join(RELEASE_BIN_DEFAULT);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"binary").unwrap();
        v(version)
    }

    /// 0.2.0 installed, then 0.3.0 (`previous` = 0.2.0), both markers on
    /// disk — the picture while the candidate runs its gate.
    fn candidate_on_disk(dir: &Path) -> (semver::Version, semver::Version) {
        let old = staged_release(dir, "0.2.0");
        let new = staged_release(dir, "0.3.0");
        switch_current(dir, &old).unwrap();
        switch_current(dir, &new).unwrap();
        write_pending_marker(dir, &new).unwrap();
        std::fs::write(attempt_marker_path(dir), b"1\n").unwrap();
        (old, new)
    }

    /// The state `start_update_with` hands to the gate: `Pending` for `new`.
    fn pending_state(new: &semver::Version, old: semver::Version, now: u64) -> UpdateState {
        let mut st = UpdateState::new(now);
        st.state = ReleaseState::Pending;
        st.target = Some(new.clone());
        st.pending = Some(PendingMarker {
            version: new.clone(),
            since: now,
        });
        st.previous = Some(old);
        st
    }

    fn facts(running: &str, now: u64) -> StepFacts {
        StepFacts {
            running: v(running),
            mode: UpdateMode::default(),
            now_secs: now,
            attempt: Some(1),
            candidate: None,
            wave_ready: false,
            wave_reason: String::new(),
            unit_name_set: true,
            rollback_available: true,
        }
    }

    #[tokio::test]
    async fn finish_gate_passed_is_healthy_and_clears_markers() {
        let dir = tmpdir("passed");
        let (old, new) = candidate_on_disk(&dir);
        let state = pending_state(&new, old.clone(), 900);
        let verdict = GateVerdict {
            passed: true,
            reason: String::new(),
        };
        let outcome = finish_gate(
            &dir,
            &state,
            verdict,
            &facts("0.3.0", 1000),
            &RestartEnv::default(),
        )
        .await
        .unwrap();
        assert_eq!(outcome, GateOutcome::Healthy);
        assert!(!pending_marker_path(&dir).exists());
        assert!(!attempt_marker_path(&dir).exists());
        let saved = load_update_state(&dir).unwrap();
        assert_eq!(saved.state, ReleaseState::Healthy);
        assert!(saved.pending.is_none());
        assert_eq!(
            saved.last_attempt.as_ref().map(|a| a.outcome),
            Some(AttemptOutcome::Healthy)
        );
        assert_eq!(saved.updated_at, 1000);
        assert_eq!(current_version(&dir).unwrap(), Some(new.clone()));
        assert_eq!(previous_version(&dir).unwrap(), Some(old.clone()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn finish_gate_failed_switches_to_previous_and_returns_restart() {
        let dir = tmpdir("failed-auto");
        let (old, new) = candidate_on_disk(&dir);
        let state = pending_state(&new, old.clone(), 900);
        let verdict = GateVerdict {
            passed: false,
            reason: "health-гейт не пройден за 120 с: локальный /api/health: нет ответа".into(),
        };
        let env = RestartEnv::from_opt(Some("echoeye.service".into()));
        let outcome = finish_gate(&dir, &state, verdict, &facts("0.3.0", 1000), &env)
            .await
            .unwrap();
        assert_eq!(
            outcome,
            GateOutcome::RolledBack {
                action: RestartAction::Requested {
                    unit: "echoeye.service".into()
                }
            }
        );
        assert_eq!(current_version(&dir).unwrap(), Some(old.clone()));
        assert!(!pending_marker_path(&dir).exists());
        assert!(!attempt_marker_path(&dir).exists());
        let saved = load_update_state(&dir).unwrap();
        assert_eq!(saved.state, ReleaseState::RollingBack);
        assert!(saved.pending.is_none());
        assert!(saved.blocked.contains(&new));
        assert!(saved.reason.contains("health-гейт не пройден"), "{}", saved.reason);
        assert_eq!(
            saved.last_attempt.as_ref().map(|a| a.outcome),
            Some(AttemptOutcome::RolledBack)
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn finish_gate_failed_without_unit_returns_manual() {
        let dir = tmpdir("failed-manual");
        let (old, new) = candidate_on_disk(&dir);
        let state = pending_state(&new, old.clone(), 900);
        let verdict = GateVerdict {
            passed: false,
            reason: "health-гейт не пройден за 120 с: нет успешного gossip-раунда".into(),
        };
        let env = RestartEnv::from_opt(None);
        let outcome = finish_gate(&dir, &state, verdict, &facts("0.3.0", 1000), &env)
            .await
            .unwrap();
        match outcome {
            GateOutcome::RolledBack {
                action: RestartAction::Manual { command },
            } => {
                assert!(command.contains("0.2.0"), "{command}");
                assert!(command.contains("EM_UNIT_NAME"), "{command}");
            }
            other => panic!("expected RolledBack/Manual, got {other:?}"),
        }
        assert_eq!(current_version(&dir).unwrap(), Some(old.clone()));
        assert!(!pending_marker_path(&dir).exists());
        assert!(!attempt_marker_path(&dir).exists());
        assert_eq!(
            load_update_state(&dir).unwrap().state,
            ReleaseState::RollingBack
        );

        // Anything but `Pending` is refused before the disk is touched.
        let err = finish_gate(
            &dir,
            &UpdateState::new(0),
            GateVerdict {
                passed: true,
                reason: String::new(),
            },
            &facts("0.3.0", 1000),
            &env,
        )
        .await
        .unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains("HealthGate"), "{text}");
        assert_eq!(current_version(&dir).unwrap(), Some(old.clone()));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

// ===========================================================================
// Stage 7a tests: `<dir>/update.toml` — defaults, load, save, gate window.
// ===========================================================================

#[cfg(test)]
mod config_tests {
    use super::*;

    /// Fresh `<tmp>/em-updcfg-<name>-<pid>`; the test removes it at the end.
    fn tmpdir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("em-updcfg-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn v(s: &str) -> semver::Version {
        semver::Version::parse(s).unwrap()
    }

    fn write(dir: &Path, text: &str) {
        std::fs::write(update_config_path(dir), text).unwrap();
    }

    #[test]
    fn update_config_defaults_are_manual_no_pin_wave_nine() {
        let cfg = UpdateConfig::default();
        assert_eq!(cfg.mode, UpdateMode::Manual);
        assert_eq!(cfg.pin, None);
        assert_eq!(cfg.wave, 9);
        assert_eq!(cfg.soak_secs, 300);
        assert_eq!(cfg.fallback_secs, 1200);
        assert_eq!(cfg.health_secs, 120);
    }

    #[test]
    fn update_config_load_missing_file_gives_defaults_without_problem() {
        let dir = tmpdir("missing");
        let loaded = load_update_config(&dir);
        assert_eq!(
            loaded,
            LoadedConfig {
                config: UpdateConfig::default(),
                problem: None,
            }
        );
        assert!(!update_config_path(&dir).exists(), "loading must not create the file");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn update_config_load_reads_every_field() {
        // The example of DECISIONS §9, verbatim.
        let dir = tmpdir("every-field");
        write(
            &dir,
            r#"# <dir>/update.toml — локальные настройки обновления; читает и пишет только демон
mode = "auto"          # auto | staged | manual
pin = "0.3.0"          # или без строки = нет пина
wave = 1
soak_secs = 300
fallback_secs = 1200
health_secs = 120
"#,
        );
        let loaded = load_update_config(&dir);
        assert_eq!(loaded.problem, None);
        assert_eq!(
            loaded.config,
            UpdateConfig {
                mode: UpdateMode::Auto,
                pin: Some(v("0.3.0")),
                wave: 1,
                soak_secs: 300,
                fallback_secs: 1200,
                health_secs: 120,
            }
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn update_config_load_partial_file_fills_defaults() {
        let dir = tmpdir("partial");
        write(&dir, "wave = 2\n");
        let loaded = load_update_config(&dir);
        assert_eq!(loaded.problem, None);
        assert_eq!(
            loaded.config,
            UpdateConfig {
                wave: 2,
                ..UpdateConfig::default()
            }
        );
        assert_eq!(loaded.config.mode, UpdateMode::Manual);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn update_config_load_ignores_unknown_keys() {
        // A file written by a newer binary must still load — the opposite
        // of what an `[update]` section in network.toml would do to 0.2.0.
        let dir = tmpdir("unknown-keys");
        write(
            &dir,
            r#"mode = "staged"
wave = 4
future_flag = true
[future_table]
key = "value"
"#,
        );
        let loaded = load_update_config(&dir);
        assert_eq!(loaded.problem, None);
        assert_eq!(loaded.config.mode, UpdateMode::Staged);
        assert_eq!(loaded.config.wave, 4);
        assert_eq!(loaded.config.pin, None);
        assert_eq!(loaded.config.soak_secs, 300);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn update_config_load_malformed_file_gives_defaults_with_problem() {
        let dir = tmpdir("malformed");
        write(&dir, "this is not TOML (((\n");
        let loaded = load_update_config(&dir);
        assert_eq!(loaded.config, UpdateConfig::default());
        assert_eq!(loaded.config.mode, UpdateMode::Manual, "a broken file keeps the node in manual");
        let problem = loaded.problem.expect("a malformed file must be reported");
        assert!(problem.contains(&update_config_path(&dir).display().to_string()), "{problem}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn update_config_load_bad_mode_or_pin_gives_defaults_with_problem() {
        // `off` is not a v1 mode; and the fields that DID parse (`wave`)
        // must not survive a rejected file.
        let dir = tmpdir("bad-mode");
        write(&dir, "mode = \"off\"\nwave = 3\n");
        let loaded = load_update_config(&dir);
        assert_eq!(loaded.config, UpdateConfig::default());
        assert_eq!(loaded.config.wave, 9);
        assert!(loaded.problem.is_some(), "`off` must be reported, not guessed");
        std::fs::remove_dir_all(&dir).unwrap();

        let dir = tmpdir("bad-pin");
        write(&dir, "mode = \"auto\"\npin = \"not-a-version\"\n");
        let loaded = load_update_config(&dir);
        assert_eq!(loaded.config, UpdateConfig::default());
        assert_eq!(loaded.config.mode, UpdateMode::Manual);
        assert!(loaded.problem.is_some(), "a non-semver pin must be reported");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn update_config_save_then_load_roundtrip() {
        let dir = tmpdir("roundtrip");
        let pinned = UpdateConfig {
            mode: UpdateMode::Staged,
            pin: Some(v("0.3.0")),
            wave: 0,
            soak_secs: 60,
            fallback_secs: 90,
            health_secs: 45,
        };
        save_update_config(&dir, &pinned).unwrap();
        let loaded = load_update_config(&dir);
        assert_eq!(loaded.problem, None);
        assert_eq!(loaded.config, pinned);

        // No pin → no `pin` line at all (the key is omitted, not emptied).
        let unpinned = UpdateConfig {
            pin: None,
            ..pinned
        };
        save_update_config(&dir, &unpinned).unwrap();
        let text = std::fs::read_to_string(update_config_path(&dir)).unwrap();
        assert!(!text.contains("pin"), "no pin must mean no pin line: {text}");
        assert!(text.contains("mode = \"staged\""), "{text}");
        assert_eq!(load_update_config(&dir).config, unpinned);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn update_config_save_is_atomic_and_leaves_no_tmp() {
        let dir = tmpdir("atomic");
        let path = update_config_path(&dir);
        let tmp = PathBuf::from(format!("{}.tmp", path.display()));
        save_update_config(&dir, &UpdateConfig::default()).unwrap();
        assert!(path.is_file());
        assert!(!tmp.exists(), "the tmp file must be renamed away");
        // Over an existing file: still exactly one file, still no tmp.
        save_update_config(&dir, &UpdateConfig { wave: 1, ..UpdateConfig::default() }).unwrap();
        assert!(!tmp.exists());
        let names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec![UPDATE_CONFIG_FILENAME.to_string()]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn update_config_save_never_touches_network_toml() {
        let dir = tmpdir("network-intact");
        let network = dir.join("network.toml");
        std::fs::write(&network, b"# known bytes\nrevision = 7\n").unwrap();
        let before = std::fs::read(&network).unwrap();
        let cfg = UpdateConfig {
            mode: UpdateMode::Auto,
            ..UpdateConfig::default()
        };
        save_update_config(&dir, &cfg).unwrap();
        assert_eq!(
            std::fs::read(&network).unwrap(),
            before,
            "network.toml must stay byte-identical"
        );
        let path = update_config_path(&dir);
        assert_eq!(path, dir.join("update.toml"));
        assert_eq!(path.file_name().unwrap().to_str(), Some(UPDATE_CONFIG_FILENAME));
        assert_eq!(load_update_config(&dir).config, cfg);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn update_config_save_missing_dir_is_error() {
        let dir = std::env::temp_dir().join(format!("em-updcfg-absent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let err = save_update_config(&dir, &UpdateConfig::default()).unwrap_err();
        assert!(!dir.exists(), "save must not create the directory");
        let text = format!("{err:#}");
        assert!(text.contains("update.toml"), "{text}");
    }

    #[test]
    fn gate_window_is_never_shorter_than_alive_secs() {
        assert_eq!(HEALTH_ALIVE_SECS, 30);
        let window = |health_secs| {
            gate_window_secs(&UpdateConfig {
                health_secs,
                ..UpdateConfig::default()
            })
        };
        assert_eq!(window(0), 30);
        assert_eq!(window(10), 30);
        assert_eq!(window(120), 120);
        assert_eq!(window(300), 300);
        assert_eq!(gate_window_secs(&UpdateConfig::default()), 120);
    }
}

// ---------- stage 7b-1: the update loop ----------
#[cfg(test)]
mod loop_tests {
    use super::*;
    use crate::config::{NetworkConfig, NodeEntry};
    use crate::transport::NodeState;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    /// The stand's network secret: the updating node builds its client from
    /// its config, the sources check the same token.
    const SECRET: &str = "test-secret";
    /// The release the stand publishes; `running` is the crate's 0.2.0.
    const TARGET: &str = "0.3.0";

    fn v(s: &str) -> semver::Version {
        semver::Version::parse(s).unwrap()
    }

    /// Fresh `<tmp>/em-loop-<name>-<pid>`; the test removes it at the end.
    fn tmpdir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("em-loop-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A good release file: 70_000 bytes, crosses the 64 KiB stream buffer.
    fn good_body() -> Vec<u8> {
        (0..70_000u32).map(|i| (i % 251) as u8).collect()
    }

    /// The same length, other bytes: a source serving these fails the
    /// sha256 check (never the size one).
    fn bad_body() -> Vec<u8> {
        (0..70_000u32).map(|i| ((i * 7 + 3) % 251) as u8).collect()
    }

    fn test_key() -> SigningKey {
        SigningKey::generate(&mut rand::rngs::OsRng)
    }

    /// A signed `0.3.0` manifest whose platform artifact describes `body`
    /// exactly; `min_runner` 0.2.0 = the running version.
    fn signed_for(body: &[u8], key: &SigningKey) -> ReleaseAnnounce {
        let manifest = ReleaseManifest {
            format: MANIFEST_FORMAT,
            version: TARGET.into(),
            released_at: "2026-11-28T20:00:00Z".into(),
            key_id: key_id(&key.verifying_key()),
            artifacts: vec![PlatformArtifact {
                target: current_target(),
                file: RELEASE_BIN_DEFAULT.into(),
                size: body.len() as u64,
                sha256: hex::encode(Sha256::digest(body)),
                min_runner: "0.2.0".into(),
            }],
        };
        sign_manifest(&manifest, key).unwrap()
    }

    /// `auto`, wave 0: the gate is ready at once, nothing waits.
    fn auto_config() -> UpdateConfig {
        UpdateConfig {
            mode: UpdateMode::Auto,
            wave: 0,
            ..UpdateConfig::default()
        }
    }

    fn no_peers() -> PeerSource {
        Arc::new(|| Vec::new())
    }

    /// A state `waiting` on `TARGET`, first seen at `seen`.
    fn waiting_state(seen: u64) -> UpdateState {
        let mut st = UpdateState::new(seen);
        st.state = ReleaseState::Waiting;
        st.target = Some(v(TARGET));
        st.target_seen_at = Some(seen);
        st
    }

    /// 1. `manual` with a valid candidate: the facts carry the mode as is,
    /// the machine blocks (nothing is downloaded), no file is touched.
    #[test]
    fn loop_facts_manual_leaves_idle_with_no_download() {
        let dir = tmpdir("manual");
        let key = test_key();
        let ann = signed_for(&good_body(), &key);
        let cfg = UpdateConfig {
            mode: UpdateMode::Manual,
            wave: 0,
            ..UpdateConfig::default()
        };
        let st = UpdateState::new(1000);
        let pubkey = key.verifying_key();
        let mut soak = SoakTracker::default();

        let facts = release_step_facts(
            &dir,
            &cfg,
            &st,
            Some(&ann),
            Some(&pubkey),
            &[],
            1000,
            true,
            &mut soak,
        )
        .unwrap();
        assert!(facts.candidate.is_some(), "a valid candidate is seen");
        assert_eq!(facts.mode, UpdateMode::Manual, "the mode is passed as is");
        assert!(facts.wave_ready, "wave 0 needs nobody");
        let next = update_step(&st, UpdateEvent::Tick, &facts).unwrap();
        // The pure machine of 6a (not to be changed) answers `manual` with
        // `blocked: manual: …` — `idle` would mean «no candidate». Nothing
        // is downloaded either way.
        assert_eq!(next.state, ReleaseState::Blocked, "{}", next.reason);
        assert!(next.reason.starts_with("manual"), "{}", next.reason);
        assert_eq!(next.target.as_ref(), Some(&v(TARGET)));
        assert!(!dir.join(RELEASES_DIRNAME).exists(), "nothing downloaded");
        assert!(
            !update_state_path(&dir).exists(),
            "building the facts writes nothing"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 2. A neighbour that rolled back on the target: rule Б — `waiting`
    /// with its name in the reason, no download.
    #[test]
    fn loop_facts_blocked_by_peer_rolled_back_waits() {
        let dir = tmpdir("peer-rollback");
        let key = test_key();
        let ann = signed_for(&good_body(), &key);
        let cfg = UpdateConfig {
            mode: UpdateMode::Auto,
            wave: 1,
            ..UpdateConfig::default()
        };
        let st = waiting_state(1000);
        let peer = PeerRelstat {
            node: "7".into(),
            wave: 0,
            running: v(TARGET),
            have: vec![],
            attempt: Some(NodeAttempt {
                version: v(TARGET),
                outcome: AttemptOutcome::RolledBack,
            }),
            mode: UpdateMode::Manual,
            wait_reason: None,
        };
        let pubkey = key.verifying_key();
        let mut soak = SoakTracker::default();

        let facts = release_step_facts(
            &dir,
            &cfg,
            &st,
            Some(&ann),
            Some(&pubkey),
            &[peer],
            1000,
            true,
            &mut soak,
        )
        .unwrap();
        assert!(!facts.wave_ready);
        assert!(
            facts.wave_reason.starts_with("заблокировано: rolled-back на ноде 7"),
            "{}",
            facts.wave_reason
        );
        let next = update_step(&st, UpdateEvent::Tick, &facts).unwrap();
        assert_eq!(next.state, ReleaseState::Waiting);
        assert!(
            next.reason.starts_with("заблокировано: rolled-back на ноде 7"),
            "{}",
            next.reason
        );
        assert!(
            !dir.join(RELEASES_DIRNAME).exists(),
            "no download while blocked"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 3. A younger wave healthy on the target, soak 300: at `t` the facts
    /// say «жду волну», at `t + 301` the gate is ready (the same tracker).
    #[test]
    fn loop_facts_waits_for_soak_then_goes() {
        let dir = tmpdir("soak");
        let key = test_key();
        let ann = signed_for(&good_body(), &key);
        let cfg = UpdateConfig {
            mode: UpdateMode::Auto,
            wave: 1,
            soak_secs: 300,
            ..UpdateConfig::default()
        };
        let st = waiting_state(1000);
        let healthy = PeerRelstat {
            node: "1".into(),
            wave: 0,
            running: v(TARGET),
            have: vec![],
            attempt: Some(NodeAttempt {
                version: v(TARGET),
                outcome: AttemptOutcome::Healthy,
            }),
            mode: UpdateMode::Manual,
            wait_reason: None,
        };
        let pubkey = key.verifying_key();
        let mut soak = SoakTracker::default();

        let facts = release_step_facts(
            &dir,
            &cfg,
            &st,
            Some(&ann),
            Some(&pubkey),
            std::slice::from_ref(&healthy),
            1000,
            true,
            &mut soak,
        )
        .unwrap();
        assert!(!facts.wave_ready);
        assert!(facts.wave_reason.starts_with("жду волну 0"), "{}", facts.wave_reason);
        let next = update_step(&st, UpdateEvent::Tick, &facts).unwrap();
        assert_eq!(next.state, ReleaseState::Waiting);
        assert!(next.reason.starts_with("жду волну"), "{}", next.reason);

        let facts = release_step_facts(
            &dir,
            &cfg,
            &next,
            Some(&ann),
            Some(&pubkey),
            std::slice::from_ref(&healthy),
            1301,
            true,
            &mut soak,
        )
        .unwrap();
        assert!(facts.wave_ready, "{}", facts.wave_reason);
        assert!(facts.wave_reason.is_empty(), "{}", facts.wave_reason);
        let next = update_step(&next, UpdateEvent::Tick, &facts).unwrap();
        assert_eq!(next.state, ReleaseState::Downloading);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 4. No younger wave in sight, `target_seen_at = Some(t)`, fallback
    /// 1200: at `t + 100` wait, at `t + 1201` go by the fallback.
    #[test]
    fn loop_facts_fallback_goes_without_lower_wave() {
        let dir = tmpdir("fallback");
        let key = test_key();
        let ann = signed_for(&good_body(), &key);
        // wave 9 (the default): no younger wave exists, only the fallback lets go
        let cfg = UpdateConfig {
            mode: UpdateMode::Auto,
            fallback_secs: 1200,
            ..UpdateConfig::default()
        };
        let st = waiting_state(1000);
        // A peer of MY wave is visible — not a younger one.
        let same_wave = PeerRelstat {
            node: "3".into(),
            wave: 9,
            running: v("0.2.0"),
            have: vec![],
            attempt: None,
            mode: UpdateMode::Manual,
            wait_reason: None,
        };
        let pubkey = key.verifying_key();
        let mut soak = SoakTracker::default();

        let facts = release_step_facts(
            &dir,
            &cfg,
            &st,
            Some(&ann),
            Some(&pubkey),
            std::slice::from_ref(&same_wave),
            1100,
            true,
            &mut soak,
        )
        .unwrap();
        assert!(!facts.wave_ready);
        assert!(facts.wave_reason.starts_with("жду"), "{}", facts.wave_reason);
        let next = update_step(&st, UpdateEvent::Tick, &facts).unwrap();
        assert_eq!(next.state, ReleaseState::Waiting);
        assert!(next.reason.starts_with("жду"), "{}", next.reason);

        let facts = release_step_facts(
            &dir,
            &cfg,
            &next,
            Some(&ann),
            Some(&pubkey),
            std::slice::from_ref(&same_wave),
            2201,
            true,
            &mut soak,
        )
        .unwrap();
        assert!(facts.wave_ready, "{}", facts.wave_reason);
        assert!(
            facts.wave_reason.starts_with("fallback:"),
            "{}",
            facts.wave_reason
        );
        let next = update_step(&next, UpdateEvent::Tick, &facts).unwrap();
        assert_eq!(next.state, ReleaseState::Downloading);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---------- the stand: source nodes behind a live router, the updating node ----------

    /// A source node of the stand: a persist dir with
    /// `releases/<TARGET>/echoeye` = `body` behind a live `transport::router`;
    /// `hits` counts its `/api/release/bin` requests.
    struct Source {
        id: u32,
        addr: String,
        hits: Arc<AtomicUsize>,
        dir: PathBuf,
        /// Kept alive for the test's sake: the server task holds a clone.
        _state: Arc<NodeState>,
    }

    /// Counts the release requests a source saw — «запросов к источнику не было».
    async fn count_bin_requests(
        axum::extract::State(hits): axum::extract::State<Arc<AtomicUsize>>,
        req: axum::extract::Request,
        next: axum::middleware::Next,
    ) -> axum::response::Response {
        if req.uri().path() == "/api/release/bin" {
            hits.fetch_add(1, Ordering::SeqCst);
        }
        next.run(req).await
    }

    /// A source node `id` serving `body` as `0.3.0` on `127.0.0.1:<port>`.
    async fn source(tag: &str, id: u32, body: &[u8]) -> Source {
        let dir = tmpdir(&format!("src-{tag}"));
        let mut cfg = NetworkConfig::bootstrap(SECRET.into(), format!("src-{tag}"));
        cfg.self_id = id;
        cfg.nodes[0].id = id;
        cfg.recompute_hash();
        let state = Arc::new(NodeState::with_persist(cfg, dir.join("network.toml")));
        let vdir = dir.join(RELEASES_DIRNAME).join(TARGET);
        std::fs::create_dir_all(&vdir).unwrap();
        std::fs::write(vdir.join(RELEASE_BIN_DEFAULT), body).unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let app = crate::transport::router(state.clone())
            .layer(axum::middleware::from_fn_with_state(hits.clone(), count_bin_requests));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Source {
            id,
            addr: format!("127.0.0.1:{port}"),
            hits,
            dir,
            _state: state,
        }
    }

    /// The updating node (id 1): a persist dir, the sources in its config
    /// in the given order (neither is a parent or seen, so this is the
    /// order of a round), the announce verified and stored, the key, the
    /// settings; the loop's options carry no jitter.
    async fn updater(
        tag: &str,
        ann: &ReleaseAnnounce,
        key: &SigningKey,
        cfg_update: UpdateConfig,
        sources: &[(u32, String)],
    ) -> (PathBuf, Arc<NodeState>, UpdateLoopOptions) {
        let dir = tmpdir(&format!("upd-{tag}"));
        let mut cfg = NetworkConfig::bootstrap(SECRET.into(), format!("upd-{tag}"));
        for (id, addr) in sources {
            cfg.nodes.push(NodeEntry {
                id: *id,
                name: format!("src-{id}"),
                public_key: None,
                address: Some(addr.clone()),
                ssh: None,
            });
        }
        cfg.recompute_hash();
        let state = Arc::new(NodeState::with_persist(cfg, dir.join("network.toml")));
        state.set_release_pubkey(Some(key.verifying_key()));
        assert!(
            state.apply_release(Some(ann)),
            "the stand's announce verifies and is stored"
        );
        state.set_update_config(cfg_update);
        // Stage 8b: by default every source of the stand has the target in
        // its `relstat.have` (wave 0 — no effect on the wave gate), so the
        // download stands pick their sources as before; a test that needs
        // another list overrides `opts.peers` after `updater`.
        let peers: Vec<PeerRelstat> = sources
            .iter()
            .map(|(id, _)| {
                PeerRelstat::new(
                    id.to_string(),
                    &NodeReleaseStatus {
                        running: v(TARGET),
                        have: vec![v(TARGET)],
                        mode: UpdateMode::Auto,
                        wave: 0,
                        attempt: None,
                        wait_reason: None,
                    },
                )
            })
            .collect();
        let opts = UpdateLoopOptions {
            tick_secs: 15,
            jitter_max_secs: 0,
            peers: Arc::new(move || peers.clone()),
            restart_env: RestartEnv::default(),
            restart: default_restart_runner(),
            legacy_probe: false,
        };
        (dir, state, opts)
    }

    /// `(id, address)` of the sources, in order.
    fn addrs(sources: &[&Source]) -> Vec<(u32, String)> {
        sources.iter().map(|s| (s.id, s.addr.clone())).collect()
    }

    fn hits(src: &Source) -> usize {
        src.hits.load(Ordering::SeqCst)
    }

    /// `<dir>/releases/0.3.0/echoeye` — the staged file.
    fn staged_file(dir: &Path) -> PathBuf {
        dir.join(RELEASES_DIRNAME).join(TARGET).join(RELEASE_BIN_DEFAULT)
    }

    /// A state file as an earlier daemon would have left it: `state` on `TARGET`.
    fn saved_state(dir: &Path, state: ReleaseState) {
        let mut st = UpdateState::new(1000);
        st.state = state;
        st.target = Some(v(TARGET));
        st.target_seen_at = Some(1000);
        save_update_state(dir, &st).unwrap();
    }

    fn cleanup(dirs: &[&Path]) {
        for d in dirs {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    /// Stage 11-r1 (found on the stand, scenario 1): the seed node has the
    /// published artifact at `releases/<target>/echoeye` and NO neighbour
    /// that has the target — it stages from its own file, verified by the
    /// usual gate, without a single request.
    #[tokio::test]
    async fn loop_tick_stages_from_the_seeds_own_artifact() {
        let key = test_key();
        let body = good_body();
        let ann = signed_for(&body, &key);
        let (dir, state, opts) = updater("seed-own", &ann, &key, auto_config(), &[]).await;
        install_running(&dir);
        let own = staged_file(&dir);
        std::fs::create_dir_all(own.parent().unwrap()).unwrap();
        std::fs::write(&own, &body).unwrap();
        std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut update = UpdateLoop::new(state, opts);

        let out = update.tick().await.unwrap();
        assert_eq!((out.before, out.after), (ReleaseState::Idle, ReleaseState::Waiting));

        let out = update.tick().await.unwrap();
        assert_eq!(
            (out.before, out.after),
            (ReleaseState::Waiting, ReleaseState::Staged),
            "{}",
            out.reason
        );
        assert_eq!(out.target, Some(v(TARGET)));
        assert_eq!(std::fs::read(&own).unwrap(), body, "the own file stays as published");
        let on_disk = load_update_state(&dir).unwrap();
        assert_eq!(on_disk.state, ReleaseState::Staged);
        assert!(on_disk.pending.is_none(), "pending is stage 7b-2");
        cleanup(&[&dir]);
    }

    /// Stage 11-r1: a file of the target version that is NOT what the signed
    /// manifest promises (other bytes, same length) is no source: with nobody
    /// to ask the node goes back to waiting with «нет источника», the file
    /// is neither staged nor removed.
    #[tokio::test]
    async fn loop_tick_does_not_stage_a_mismatching_own_artifact() {
        let key = test_key();
        let body = good_body();
        let ann = signed_for(&body, &key);
        let (dir, state, opts) = updater("seed-own-bad", &ann, &key, auto_config(), &[]).await;
        install_running(&dir);
        let own = staged_file(&dir);
        std::fs::create_dir_all(own.parent().unwrap()).unwrap();
        std::fs::write(&own, bad_body()).unwrap();
        std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut update = UpdateLoop::new(state, opts);

        let out = update.tick().await.unwrap();
        assert_eq!((out.before, out.after), (ReleaseState::Idle, ReleaseState::Waiting));

        let out = update.tick().await.unwrap();
        assert_eq!(out.before, ReleaseState::Waiting, "{}", out.reason);
        assert_eq!(out.after, ReleaseState::Waiting, "{}", out.reason);
        assert!(out.reason.starts_with("нет источника"), "reason: {}", out.reason);
        assert_eq!(std::fs::read(&own).unwrap(), bad_body(), "the file is left in place");
        assert_ne!(load_update_state(&dir).unwrap().state, ReleaseState::Staged);
        cleanup(&[&dir]);
    }

    /// Stage 11-r1: a mismatching own file does not stop a good download —
    /// the neighbour's verified bytes replace it and the node stages.
    #[tokio::test]
    async fn loop_tick_prefers_a_verified_download_over_a_mismatching_own_file() {
        let key = test_key();
        let body = good_body();
        let ann = signed_for(&body, &key);
        let src = source("own-bad-src", 2, &body).await;
        let (dir, state, opts) =
            updater("own-bad-src", &ann, &key, auto_config(), &addrs(&[&src])).await;
        install_running(&dir);
        let own = staged_file(&dir);
        std::fs::create_dir_all(own.parent().unwrap()).unwrap();
        std::fs::write(&own, bad_body()).unwrap();
        std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut update = UpdateLoop::new(state, opts);

        update.tick().await.unwrap();
        let out = update.tick().await.unwrap();
        assert_eq!(
            (out.before, out.after),
            (ReleaseState::Waiting, ReleaseState::Staged),
            "{}",
            out.reason
        );
        assert_eq!(std::fs::read(staged_file(&dir)).unwrap(), body, "the neighbour's bytes win");
        assert_eq!(hits(&src), 1, "one request");
        cleanup(&[&dir, &src.dir]);
    }

    // ---------- stage 7b-2: staged → pending, the restart runner, commands ----------

    /// A restart runner that records the unit names it is asked to restart
    /// and always succeeds; the calls are read through the shared vector.
    fn recording_runner() -> (RestartRunner, Arc<std::sync::Mutex<Vec<String>>>) {
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = calls.clone();
        let run = move |unit: String| -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> {
            sink.lock().unwrap().push(unit);
            Box::pin(async { Ok(()) })
        };
        (Arc::new(run), calls)
    }

    /// The same, but every call fails — «рестарт не удался».
    fn failing_runner() -> (RestartRunner, Arc<std::sync::Mutex<Vec<String>>>) {
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = calls.clone();
        let run = move |unit: String| -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> {
            sink.lock().unwrap().push(unit.clone());
            Box::pin(async move { Err(anyhow!("restart failed (test): {unit}")) })
        };
        (Arc::new(run), calls)
    }

    /// Waits (≤ 3 s) until the recording runner saw `n` calls — the loop
    /// task restarts only AFTER it has answered, so the call may lag the
    /// answer by a few scheduler turns. Returns the calls seen by then.
    async fn restart_calls(calls: &Arc<std::sync::Mutex<Vec<String>>>, n: usize) -> Vec<String> {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let seen = calls.lock().unwrap().clone();
            if seen.len() >= n || Instant::now() >= deadline {
                return seen;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// `releases/0.2.0/echoeye` (any bytes) with `current` AND `previous`
    /// → 0.2.0 — the links as [`switch_current`] leaves them after one
    /// install, in the form [`linked_version`] reads (the version name).
    /// This is what makes `rollback_available` true for the facts.
    fn install_running(dir: &Path) {
        let file = dir.join(RELEASES_DIRNAME).join("0.2.0").join(RELEASE_BIN_DEFAULT);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"binary").unwrap();
        let releases = dir.join(RELEASES_DIRNAME);
        replace_symlink(&releases, RELEASE_CURRENT_LINK, "0.2.0").unwrap();
        replace_symlink(&releases, RELEASE_PREVIOUS_LINK, "0.2.0").unwrap();
    }

    /// The «already staged» stand: the running release with both links,
    /// `releases/0.3.0/echoeye` (any bytes — nothing is verified here),
    /// the state file `staged` on 0.3.0; the announce, the key and the
    /// `auto` / wave 0 settings as in [`updater`], no sources. Options: no
    /// jitter, the unit name from `unit`, the restart through `restart`.
    async fn staged_updater(
        tag: &str,
        key: &SigningKey,
        unit: Option<&str>,
        restart: RestartRunner,
    ) -> (PathBuf, Arc<NodeState>, UpdateLoopOptions) {
        let body = good_body();
        let ann = signed_for(&body, key);
        let (dir, state, mut opts) = updater(tag, &ann, key, auto_config(), &[]).await;
        install_running(&dir);
        let candidate = dir.join(RELEASES_DIRNAME).join(TARGET).join(RELEASE_BIN_DEFAULT);
        std::fs::create_dir_all(candidate.parent().unwrap()).unwrap();
        std::fs::write(&candidate, b"binary").unwrap();
        saved_state(&dir, ReleaseState::Staged);
        opts.restart_env = RestartEnv::from_opt(unit.map(str::to_string));
        opts.restart = restart;
        (dir, state, opts)
    }

    /// A `pending` state on 0.3.0 (previous 0.2.0), as `begin_pending`
    /// would write it — without the `.pending` marker.
    fn pending_state_file(dir: &Path) {
        let mut st = UpdateState::new(1000);
        st.state = ReleaseState::Pending;
        st.target = Some(v(TARGET));
        st.target_seen_at = Some(1000);
        st.pending = Some(PendingMarker {
            version: v(TARGET),
            since: 1000,
        });
        st.previous = Some(v("0.2.0"));
        save_update_state(dir, &st).unwrap();
    }

    /// 5. The whole chain: idle → (tick) waiting → (tick) downloading → the
    /// file verified on disk → staged, and the file on disk says so.
    #[tokio::test]
    async fn loop_tick_downloads_verifies_and_stages() {
        let key = test_key();
        let body = good_body();
        let ann = signed_for(&body, &key);
        let src = source("stage", 2, &body).await;
        let (dir, state, opts) = updater("stage", &ann, &key, auto_config(), &addrs(&[&src])).await;
        let mut update = UpdateLoop::new(state, opts);
        assert_eq!(
            load_update_state(&dir).unwrap().state,
            ReleaseState::Idle,
            "no file yet = idle"
        );

        let out = update.tick().await.unwrap();
        assert_eq!((out.before, out.after), (ReleaseState::Idle, ReleaseState::Waiting));
        assert_eq!(out.target, Some(v(TARGET)));
        let on_disk = load_update_state(&dir).unwrap();
        assert_eq!(on_disk.state, ReleaseState::Waiting);
        assert_eq!(on_disk.target, Some(v(TARGET)));
        assert!(
            !dir.join(RELEASES_DIRNAME).exists(),
            "waiting downloads nothing"
        );
        assert_eq!(hits(&src), 0, "waiting spends no request");

        let out = update.tick().await.unwrap();
        assert_eq!(
            (out.before, out.after),
            (ReleaseState::Waiting, ReleaseState::Staged),
            "{}",
            out.reason
        );
        assert_eq!(out.target, Some(v(TARGET)));
        let file = staged_file(&dir);
        assert_eq!(std::fs::read(&file).unwrap(), body, "the bytes as served");
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o755, "mode {mode:o}");
        assert!(
            !file.with_file_name("echoeye.part").exists(),
            "no .part left"
        );
        let text = std::fs::read_to_string(update_state_path(&dir)).unwrap();
        assert!(text.contains("\"staged\""), "update-state.json says staged: {text}");
        let on_disk = load_update_state(&dir).unwrap();
        assert_eq!(on_disk.state, ReleaseState::Staged);
        assert!(on_disk.pending.is_none(), "pending is stage 7b-2");
        assert_eq!(hits(&src), 1, "one request");
        assert!(
            !dir.join(RELEASES_DIRNAME).join(RELEASE_CURRENT_LINK).exists(),
            "current is not switched in 7b-1"
        );
        cleanup(&[&dir, &src.dir]);
    }

    /// 6. The first source serves other bytes (sha256 off), the second the
    /// right ones: staged, and the first one is in the loop's bad list.
    #[tokio::test]
    async fn loop_tick_bad_sha_marks_source_and_tries_next() {
        let key = test_key();
        let body = good_body();
        let ann = signed_for(&body, &key);
        let bad = source("badsha-bad", 2, &bad_body()).await;
        let good = source("badsha-good", 3, &body).await;
        let (dir, state, opts) = updater("badsha", &ann, &key, auto_config(), &addrs(&[&bad, &good])).await;
        let mut update = UpdateLoop::new(state, opts);
        update.tick().await.unwrap();
        let out = update.tick().await.unwrap();
        assert_eq!(
            (out.before, out.after),
            (ReleaseState::Waiting, ReleaseState::Staged),
            "{}",
            out.reason
        );
        assert_eq!(hits(&bad), 1, "the bad source was asked once");
        assert_eq!(hits(&good), 1, "then the good one");
        assert_eq!(update.bad_source_ids(), vec![bad.id], "the bad source is marked");
        assert_eq!(std::fs::read(staged_file(&dir)).unwrap(), body, "the good bytes won");
        assert_eq!(load_update_state(&dir).unwrap().state, ReleaseState::Staged);
        cleanup(&[&dir, &bad.dir, &good.dir]);
    }

    /// 7. No source but self: `downloading` goes back to `waiting` with
    /// «нет источника: …», nothing is downloaded.
    #[tokio::test]
    async fn loop_tick_unreachable_sources_return_to_waiting() {
        let key = test_key();
        let ann = signed_for(&good_body(), &key);
        let (dir, state, opts) = updater("nosrc", &ann, &key, auto_config(), &[]).await;
        saved_state(&dir, ReleaseState::Downloading);
        let mut update = UpdateLoop::new(state, opts);

        let out = update.tick().await.unwrap();
        assert_eq!(
            (out.before, out.after),
            (ReleaseState::Downloading, ReleaseState::Waiting)
        );
        assert!(out.reason.starts_with("нет источника:"), "{}", out.reason);
        assert!(out.reason.contains(TARGET), "{}", out.reason);
        let on_disk = load_update_state(&dir).unwrap();
        assert_eq!(on_disk.state, ReleaseState::Waiting);
        assert_eq!(on_disk.reason, out.reason, "the reason is on disk");
        assert!(
            !dir.join(RELEASES_DIRNAME).join(TARGET).exists(),
            "nothing was downloaded"
        );
        // The next tick is the same picture again — nobody to ask is not an attempt.
        let again = update.tick().await.unwrap();
        assert_eq!(
            (again.before, again.after),
            (ReleaseState::Waiting, ReleaseState::Waiting)
        );
        assert!(again.reason.starts_with("нет источника:"), "{}", again.reason);
        cleanup(&[&dir]);
    }

    /// 8. Two bad sources: `failed`, the target in `blocked`, `last_attempt`
    /// = failed. The pure machine needs `attempts >= 3` AND `bad >= 2` for
    /// `failed`, so a third source nobody listens on (a transport failure,
    /// not a bad one) closes the series; with two sources alone the machine
    /// says «нет источника».
    #[tokio::test]
    async fn loop_tick_two_bad_sources_fail_and_block_target() {
        let key = test_key();
        let ann = signed_for(&good_body(), &key);
        let bad1 = source("fail-1", 2, &bad_body()).await;
        let bad2 = source("fail-2", 3, &bad_body()).await;
        let dead_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let mut sources = addrs(&[&bad1, &bad2]);
        sources.push((4, format!("127.0.0.1:{dead_port}")));
        let (dir, state, opts) = updater("fail", &ann, &key, auto_config(), &sources).await;
        saved_state(&dir, ReleaseState::Downloading);
        let mut update = UpdateLoop::new(state, opts);

        let out = update.tick().await.unwrap();
        assert_eq!(
            (out.before, out.after),
            (ReleaseState::Downloading, ReleaseState::Failed),
            "{}",
            out.reason
        );
        assert_eq!((hits(&bad1), hits(&bad2)), (1, 1));
        assert_eq!(update.bad_source_ids(), vec![bad1.id, bad2.id]);
        assert!(!staged_file(&dir).exists(), "no file from a bad source");
        let text = std::fs::read_to_string(update_state_path(&dir)).unwrap();
        assert!(text.contains("\"failed\""), "update-state.json says failed: {text}");
        let on_disk = load_update_state(&dir).unwrap();
        assert_eq!(on_disk.state, ReleaseState::Failed);
        assert!(on_disk.blocked.contains(&v(TARGET)), "{:?}", on_disk.blocked);
        let last = on_disk.last_attempt.as_ref().expect("last_attempt is written");
        assert_eq!(last.version, v(TARGET));
        assert_eq!(last.outcome, AttemptOutcome::Failed);
        cleanup(&[&dir, &bad1.dir, &bad2.dir]);
    }

    /// 9. `pin 0.3.1`, candidate 0.3.0: blocked with a «pin…» reason, and
    /// the source is never asked.
    #[tokio::test]
    async fn loop_tick_pin_mismatch_blocks_without_download() {
        let key = test_key();
        let body = good_body();
        let ann = signed_for(&body, &key);
        let src = source("pin", 2, &body).await;
        let cfg_update = UpdateConfig {
            pin: Some(v("0.3.1")),
            ..auto_config()
        };
        let (dir, state, opts) = updater("pin", &ann, &key, cfg_update, &addrs(&[&src])).await;
        let mut update = UpdateLoop::new(state, opts);

        let out = update.tick().await.unwrap();
        assert_eq!(
            (out.before, out.after),
            (ReleaseState::Idle, ReleaseState::Blocked)
        );
        assert!(out.reason.starts_with("pin"), "{}", out.reason);
        let on_disk = load_update_state(&dir).unwrap();
        assert_eq!(on_disk.state, ReleaseState::Blocked);
        assert_eq!(on_disk.reason, out.reason);
        assert_eq!(hits(&src), 0, "no request was made");
        assert!(!dir.join(RELEASES_DIRNAME).exists(), "nothing downloaded");
        cleanup(&[&dir, &src.dir]);
    }

    /// 10. `auto` without `EM_UNIT_NAME`: downloaded and verified —
    /// `staged`, never `pending`. The third tick runs the machine over
    /// the staged node (7b-2): it stays `staged` with the «нет EM_UNIT_NAME»
    /// hint and WRITES the file (the reason is new), but nothing is
    /// applied — no pending, no marker, `current` still 0.2.0, no second
    /// download. The stand gets `current`/`previous` → 0.2.0 so that a
    /// rollback target exists: without it the machine goes `blocked`
    /// («no previous release») BEFORE it looks at the unit name.
    #[tokio::test]
    async fn loop_tick_auto_without_unit_name_stages_only() {
        let key = test_key();
        let body = good_body();
        let ann = signed_for(&body, &key);
        let src = source("nounit", 2, &body).await;
        let (dir, state, opts) = updater("nounit", &ann, &key, auto_config(), &addrs(&[&src])).await;
        install_running(&dir);
        let mut update = UpdateLoop::new(state, opts);
        update.tick().await.unwrap();
        let out = update.tick().await.unwrap();
        assert_eq!(
            (out.before, out.after),
            (ReleaseState::Waiting, ReleaseState::Staged),
            "{}",
            out.reason
        );
        assert_eq!(std::fs::read(staged_file(&dir)).unwrap(), body);
        let on_disk = load_update_state(&dir).unwrap();
        assert_eq!(on_disk.state, ReleaseState::Staged);
        assert_ne!(on_disk.state, ReleaseState::Pending);
        assert!(on_disk.pending.is_none());
        let bytes_before = std::fs::read(update_state_path(&dir)).unwrap();

        let again = update.tick().await.unwrap();
        assert_eq!(
            (again.before, again.after),
            (ReleaseState::Staged, ReleaseState::Staged),
            "{}",
            again.reason
        );
        assert!(again.reason.starts_with("нет EM_UNIT_NAME"), "{}", again.reason);
        assert!(again.restart.is_none());
        let after = load_update_state(&dir).unwrap();
        assert_eq!(after.state, ReleaseState::Staged);
        assert!(after.pending.is_none(), "not pending");
        assert!(read_pending_marker(&dir).unwrap().is_none(), "no marker");
        assert!(
            std::fs::read(update_state_path(&dir)).unwrap() != bytes_before,
            "the hint is written to the file"
        );
        assert_eq!(current_version(&dir).unwrap(), Some(v("0.2.0")), "current is not switched");
        assert_eq!(hits(&src), 1, "no second download");
        cleanup(&[&dir, &src.dir]);
    }

    // 11. (7b-2) The former `loop_tick_leaves_existing_staged_untouched`
    // pinned the old «a tick skips `staged`» rule and was removed: the
    // tick now runs the machine over `staged` — see
    // `loop_tick_staged_without_previous_link_blocks`,
    // `loop_tick_staged_mode_stays_staged` and
    // `loop_tick_auto_without_unit_name_stays_staged_with_hint`.

    /// 12. After ticks that changed the state: no `update-state.json.tmp`
    /// in the dir, and the file reads back with `load_update_state`.
    #[tokio::test]
    async fn loop_state_file_is_written_atomically() {
        let key = test_key();
        let body = good_body();
        let ann = signed_for(&body, &key);
        let src = source("atomic", 2, &body).await;
        let (dir, state, opts) = updater("atomic", &ann, &key, auto_config(), &addrs(&[&src])).await;
        let mut update = UpdateLoop::new(state, opts);

        let out = update.tick().await.unwrap();
        assert_eq!(out.after, ReleaseState::Waiting, "a write happened");
        let names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(names.iter().any(|n| n == "update-state.json"), "{names:?}");
        assert!(!names.iter().any(|n| n.ends_with(".tmp")), "{names:?}");
        assert_eq!(load_update_state(&dir).unwrap().state, ReleaseState::Waiting);

        // downloading → staged: two more writes, still no tmp
        let out = update.tick().await.unwrap();
        assert_eq!(out.after, ReleaseState::Staged, "{}", out.reason);
        let names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(!names.iter().any(|n| n.ends_with(".tmp")), "{names:?}");
        let on_disk = load_update_state(&dir).unwrap();
        assert_eq!(on_disk.state, ReleaseState::Staged);
        assert!(on_disk.updated_at > 0, "updated_at is written");
        cleanup(&[&dir, &src.dir]);
    }

    /// 13. The spawned task: `tick_secs = 1`, no jitter, the stand of test
    /// 5 — within 6 s the file says `staged`.
    #[tokio::test]
    async fn spawn_update_loop_reaches_staged() {
        let key = test_key();
        let body = good_body();
        let ann = signed_for(&body, &key);
        let src = source("spawn", 2, &body).await;
        let (dir, state, mut opts) = updater("spawn", &ann, &key, auto_config(), &addrs(&[&src])).await;
        opts.tick_secs = 1;
        let handle = spawn_update_loop(state, opts);

        let deadline = Instant::now() + Duration::from_secs(6);
        let mut staged = None;
        while staged.is_none() && Instant::now() < deadline {
            staged = load_update_state(&dir)
                .ok()
                .filter(|st| st.state == ReleaseState::Staged);
            if staged.is_none() {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
        handle.abort();
        let staged = staged.expect("staged within 6 s");
        assert_eq!(staged.target, Some(v(TARGET)));
        assert_eq!(std::fs::read(staged_file(&dir)).unwrap(), body);
        assert_eq!(hits(&src), 1, "one request");
        cleanup(&[&dir, &src.dir]);
    }

    // ---------- 14–19: staged → pending on a tick (7b-2) ----------

    /// 14. `staged` + `auto` + a unit name: one tick applies — the file
    /// says `pending` (0.3.0, previous 0.2.0), the `.pending` marker is
    /// written, `.attempt` is gone, `current` → 0.3.0, `previous` → 0.2.0;
    /// the runner is asked exactly once, with the unit name.
    #[tokio::test]
    async fn loop_tick_auto_applies_staged_switches_current_and_restarts() {
        let key = test_key();
        let (runner, calls) = recording_runner();
        let (dir, state, opts) =
            staged_updater("apply", &key, Some("echoeye.service"), runner).await;
        std::fs::write(attempt_marker_path(&dir), b"1\n").unwrap();
        let mut update = UpdateLoop::new(state, opts);

        let out = update.tick().await.unwrap();
        assert_eq!(
            (out.before, out.after),
            (ReleaseState::Staged, ReleaseState::Pending),
            "{}",
            out.reason
        );
        assert_eq!(
            out.restart,
            Some(RestartAction::Requested {
                unit: "echoeye.service".into()
            })
        );
        let on_disk = load_update_state(&dir).unwrap();
        assert_eq!(on_disk.state, ReleaseState::Pending);
        assert_eq!(on_disk.pending.as_ref().map(|p| p.version.clone()), Some(v(TARGET)));
        assert_eq!(on_disk.previous, Some(v("0.2.0")));
        assert_eq!(read_pending_marker(&dir).unwrap(), Some(v(TARGET)));
        assert!(!attempt_marker_path(&dir).exists(), ".attempt is cleared");
        assert_eq!(current_version(&dir).unwrap(), Some(v(TARGET)));
        assert_eq!(previous_version(&dir).unwrap(), Some(v("0.2.0")));
        assert_eq!(*calls.lock().unwrap(), vec!["echoeye.service".to_string()]);
        cleanup(&[&dir]);
    }

    /// 15. Mode `staged` (a unit name is set): the machine keeps `staged`
    /// with its hint, nothing is switched, the runner is not asked.
    #[tokio::test]
    async fn loop_tick_staged_mode_stays_staged() {
        let key = test_key();
        let (runner, calls) = recording_runner();
        let (dir, state, opts) =
            staged_updater("mode-staged", &key, Some("echoeye.service"), runner).await;
        state.set_update_config(UpdateConfig {
            mode: UpdateMode::Staged,
            wave: 0,
            ..UpdateConfig::default()
        });
        let mut update = UpdateLoop::new(state, opts);

        let out = update.tick().await.unwrap();
        assert_eq!(
            (out.before, out.after),
            (ReleaseState::Staged, ReleaseState::Staged),
            "{}",
            out.reason
        );
        assert!(out.reason.starts_with("staged:"), "{}", out.reason);
        assert!(out.restart.is_none());
        assert_eq!(load_update_state(&dir).unwrap().state, ReleaseState::Staged);
        assert!(read_pending_marker(&dir).unwrap().is_none(), "no marker");
        assert_eq!(current_version(&dir).unwrap(), Some(v("0.2.0")));
        assert!(calls.lock().unwrap().is_empty(), "the runner is not asked");
        cleanup(&[&dir]);
    }

    /// 16. `auto` without a unit name (DECISIONS §10): stays `staged` with
    /// the «нет EM_UNIT_NAME» hint, nothing is switched, the runner is not
    /// asked.
    #[tokio::test]
    async fn loop_tick_auto_without_unit_name_stays_staged_with_hint() {
        let key = test_key();
        let (runner, calls) = recording_runner();
        let (dir, state, opts) = staged_updater("no-unit", &key, None, runner).await;
        let mut update = UpdateLoop::new(state, opts);

        let out = update.tick().await.unwrap();
        assert_eq!(
            (out.before, out.after),
            (ReleaseState::Staged, ReleaseState::Staged),
            "{}",
            out.reason
        );
        assert!(out.reason.starts_with("нет EM_UNIT_NAME"), "{}", out.reason);
        assert!(out.restart.is_none());
        assert_eq!(load_update_state(&dir).unwrap().state, ReleaseState::Staged);
        assert!(read_pending_marker(&dir).unwrap().is_none(), "no marker");
        assert_eq!(current_version(&dir).unwrap(), Some(v("0.2.0")));
        assert!(calls.lock().unwrap().is_empty(), "the runner is not asked");
        cleanup(&[&dir]);
    }

    /// 17. No `previous` link — nothing to roll back to: the tick goes
    /// `blocked` with the reason, nothing is switched, the runner is not
    /// asked.
    #[tokio::test]
    async fn loop_tick_staged_without_previous_link_blocks() {
        let key = test_key();
        let (runner, calls) = recording_runner();
        let (dir, state, opts) =
            staged_updater("no-previous", &key, Some("echoeye.service"), runner).await;
        std::fs::remove_file(dir.join(RELEASES_DIRNAME).join(RELEASE_PREVIOUS_LINK)).unwrap();
        let mut update = UpdateLoop::new(state, opts);

        let out = update.tick().await.unwrap();
        assert_eq!(
            (out.before, out.after),
            (ReleaseState::Staged, ReleaseState::Blocked),
            "{}",
            out.reason
        );
        assert!(out.reason.starts_with("no previous release"), "{}", out.reason);
        assert!(out.restart.is_none());
        let on_disk = load_update_state(&dir).unwrap();
        assert_eq!(on_disk.state, ReleaseState::Blocked);
        assert!(on_disk.pending.is_none());
        assert!(read_pending_marker(&dir).unwrap().is_none(), "no marker");
        assert_eq!(current_version(&dir).unwrap(), Some(v("0.2.0")));
        assert!(calls.lock().unwrap().is_empty(), "the runner is not asked");
        cleanup(&[&dir]);
    }

    /// 18. The state file says `pending` (0.3.0) but `releases/.pending` is
    /// missing — the window between the two writes: the tick repairs the
    /// marker and `current`, asks for the restart once; the next tick
    /// changes nothing and rewrites nothing.
    #[tokio::test]
    async fn loop_pending_without_marker_is_repaired_on_tick() {
        let key = test_key();
        let (runner, calls) = recording_runner();
        let (dir, state, opts) =
            staged_updater("repair", &key, Some("echoeye.service"), runner).await;
        pending_state_file(&dir);
        assert!(read_pending_marker(&dir).unwrap().is_none(), "the stand has no marker");
        let mut update = UpdateLoop::new(state, opts);

        let out = update.tick().await.unwrap();
        assert_eq!(
            (out.before, out.after),
            (ReleaseState::Pending, ReleaseState::Pending),
            "{}",
            out.reason
        );
        assert!(matches!(out.restart, Some(RestartAction::Requested { .. })), "{:?}", out.restart);
        assert_eq!(read_pending_marker(&dir).unwrap(), Some(v(TARGET)), "the marker is back");
        assert_eq!(current_version(&dir).unwrap(), Some(v(TARGET)));
        assert_eq!(calls.lock().unwrap().len(), 1);
        let bytes = std::fs::read(update_state_path(&dir)).unwrap();

        let again = update.tick().await.unwrap();
        assert_eq!(
            (again.before, again.after),
            (ReleaseState::Pending, ReleaseState::Pending)
        );
        assert!(again.restart.is_none(), "the marker is there — nothing to repair");
        assert_eq!(calls.lock().unwrap().len(), 1, "no second restart");
        assert_eq!(
            std::fs::read(update_state_path(&dir)).unwrap(),
            bytes,
            "the state file is not rewritten"
        );
        cleanup(&[&dir]);
    }

    /// 19. A failing restart (DECISIONS §10): the tick still ends `Ok`,
    /// the disk keeps `pending` + the marker + `current` → 0.3.0; the next
    /// tick neither retries the restart nor rewrites the file.
    #[tokio::test]
    async fn loop_failed_restart_keeps_pending_and_does_not_retry() {
        let key = test_key();
        let (runner, calls) = failing_runner();
        let (dir, state, opts) =
            staged_updater("fail-restart", &key, Some("echoeye.service"), runner).await;
        let mut update = UpdateLoop::new(state, opts);

        let out = update.tick().await.unwrap();
        assert_eq!(out.after, ReleaseState::Pending, "{}", out.reason);
        assert!(out.restart.is_some());
        assert_eq!(load_update_state(&dir).unwrap().state, ReleaseState::Pending);
        assert_eq!(read_pending_marker(&dir).unwrap(), Some(v(TARGET)));
        assert_eq!(current_version(&dir).unwrap(), Some(v(TARGET)));
        assert_eq!(calls.lock().unwrap().len(), 1);
        let bytes = std::fs::read(update_state_path(&dir)).unwrap();

        let again = update.tick().await.unwrap();
        assert_eq!(
            (again.before, again.after),
            (ReleaseState::Pending, ReleaseState::Pending)
        );
        assert!(again.restart.is_none(), "no retry");
        assert_eq!(calls.lock().unwrap().len(), 1, "the runner is not asked again");
        assert_eq!(
            std::fs::read(update_state_path(&dir)).unwrap(),
            bytes,
            "the state file is not rewritten"
        );
        cleanup(&[&dir]);
    }

    // ---------- 20–25: the command channel (7b-2) ----------

    /// 20. `release apply 0.3.0` through the real channel, a unit name
    /// set: the command does not care about the mode (here `manual`), the
    /// effects run, the answer is `pending` without a restart command,
    /// the unit is restarted — after the answer.
    #[tokio::test]
    async fn loop_apply_command_restarts_under_systemd() {
        let key = test_key();
        let (runner, calls) = recording_runner();
        let (dir, state, mut opts) =
            staged_updater("cmd-apply", &key, Some("echoeye.service"), runner).await;
        state.set_update_config(UpdateConfig {
            mode: UpdateMode::Manual,
            wave: 0,
            ..UpdateConfig::default()
        });
        opts.tick_secs = 60;
        let handle = spawn_update_loop(state.clone(), opts);

        let out = tokio::time::timeout(Duration::from_secs(3), state.update_commands().apply(v(TARGET)))
            .await
            .expect("answered without waiting for the tick")
            .unwrap();
        assert_eq!(out.state, ReleaseState::Pending, "{}", out.reason);
        assert!(out.restart_cmd.is_none(), "{:?}", out.restart_cmd);
        assert_eq!(out.target, Some(v(TARGET)));
        assert_eq!(load_update_state(&dir).unwrap().state, ReleaseState::Pending);
        assert_eq!(read_pending_marker(&dir).unwrap(), Some(v(TARGET)));
        assert_eq!(current_version(&dir).unwrap(), Some(v(TARGET)));
        assert_eq!(
            restart_calls(&calls, 1).await,
            vec!["echoeye.service".to_string()],
            "restarted after the answer"
        );
        handle.abort();
        cleanup(&[&dir]);
    }

    /// 21. `release apply` without a unit name: `current` is switched, the
    /// runner is not asked, the answer carries the operator's restart
    /// command.
    #[tokio::test]
    async fn loop_apply_command_without_unit_name_answers_with_restart_cmd() {
        let key = test_key();
        let (runner, calls) = recording_runner();
        let (dir, state, mut opts) = staged_updater("cmd-nounit", &key, None, runner).await;
        opts.tick_secs = 60;
        let handle = spawn_update_loop(state.clone(), opts);

        let out = tokio::time::timeout(Duration::from_secs(3), state.update_commands().apply(v(TARGET)))
            .await
            .expect("answered without waiting for the tick")
            .unwrap();
        assert_eq!(out.state, ReleaseState::Pending, "{}", out.reason);
        let command = out.restart_cmd.as_deref().expect("restart_cmd for the operator");
        assert!(command.contains("рестарт руками"), "{command}");
        assert!(command.contains("0.3.0"), "{command}");
        assert_eq!(current_version(&dir).unwrap(), Some(v(TARGET)));
        assert!(calls.lock().unwrap().is_empty(), "the runner is not asked");
        handle.abort();
        cleanup(&[&dir]);
    }

    /// 22. `apply` for a version that is not the staged one → `Err` naming
    /// the staged one; `apply` in `idle` → `Err` naming the state; the
    /// file and `current` stay as they were, the runner is not asked.
    #[tokio::test]
    async fn loop_apply_command_refuses_other_version_and_other_state() {
        let key = test_key();
        let (runner, calls) = recording_runner();
        let (dir, state, mut opts) =
            staged_updater("cmd-refuse", &key, Some("echoeye.service"), runner).await;
        opts.tick_secs = 60;
        let handle = spawn_update_loop(state.clone(), opts);
        let file = update_state_path(&dir);
        let before = std::fs::read(&file).unwrap();

        let err = tokio::time::timeout(Duration::from_secs(3), state.update_commands().apply(v("0.3.1")))
            .await
            .expect("answered")
            .unwrap_err()
            .to_string();
        assert!(err.contains("0.3.0") && err.contains("0.3.1"), "{err}");
        assert_eq!(std::fs::read(&file).unwrap(), before, "the file is untouched");
        assert_eq!(current_version(&dir).unwrap(), Some(v("0.2.0")));

        saved_state(&dir, ReleaseState::Idle);
        let before = std::fs::read(&file).unwrap();
        let err = tokio::time::timeout(Duration::from_secs(3), state.update_commands().apply(v(TARGET)))
            .await
            .expect("answered")
            .unwrap_err()
            .to_string();
        assert!(err.contains("idle") && err.contains("staged"), "{err}");
        assert_eq!(std::fs::read(&file).unwrap(), before, "the file is untouched");
        assert!(calls.lock().unwrap().is_empty(), "the runner is not asked");
        handle.abort();
        cleanup(&[&dir]);
    }

    /// 23. `release unblock 0.3.0`: the deny-list loses it, on disk and in
    /// the answer; a version that was not in the list is still `Ok` and
    /// changes nothing.
    #[tokio::test]
    async fn loop_unblock_command_clears_blocked_and_answers() {
        let key = test_key();
        let (runner, calls) = recording_runner();
        let (dir, state, mut opts) =
            staged_updater("cmd-unblock", &key, Some("echoeye.service"), runner).await;
        let mut st = load_update_state(&dir).unwrap();
        st.blocked = vec![v(TARGET), v("0.3.1")];
        save_update_state(&dir, &st).unwrap();
        opts.tick_secs = 60;
        let handle = spawn_update_loop(state.clone(), opts);

        let out = tokio::time::timeout(Duration::from_secs(3), state.update_commands().unblock(v(TARGET)))
            .await
            .expect("answered")
            .unwrap();
        assert_eq!(out.state, ReleaseState::Staged, "{}", out.reason);
        assert_eq!(out.blocked, vec![v("0.3.1")]);
        assert_eq!(load_update_state(&dir).unwrap().blocked, vec![v("0.3.1")]);

        let out = tokio::time::timeout(Duration::from_secs(3), state.update_commands().unblock(v("0.9.9")))
            .await
            .expect("answered")
            .unwrap();
        assert_eq!(out.blocked, vec![v("0.3.1")], "a version not in the list changes nothing");
        assert_eq!(load_update_state(&dir).unwrap().blocked, vec![v("0.3.1")]);
        assert!(calls.lock().unwrap().is_empty(), "the runner is not asked");
        handle.abort();
        cleanup(&[&dir]);
    }

    /// 24. No loop published its sender: a closed handle, and the handle
    /// of a state without a loop, answer every command with an `Err`.
    #[tokio::test]
    async fn loop_commands_without_loop_are_an_error() {
        let err = UpdateCommands::closed().apply(v(TARGET)).await.unwrap_err();
        assert!(err.to_string().contains("not running"), "{err:#}");
        let err = UpdateCommands::closed().unblock(v(TARGET)).await.unwrap_err();
        assert!(err.to_string().contains("not running"), "{err:#}");
        let state = NodeState::new(NetworkConfig::bootstrap(SECRET.into(), "no-loop".into()));
        let err = state.update_commands().apply(v(TARGET)).await.unwrap_err();
        assert!(err.to_string().contains("not running"), "{err:#}");
    }

    /// 25. The spawned loop with `tick_secs = 60`: a command is answered
    /// at once — it does not wait for the first tick — and the restart
    /// follows the answer.
    #[tokio::test]
    async fn loop_spawned_loop_answers_command_before_first_tick() {
        let key = test_key();
        let (runner, calls) = recording_runner();
        let (dir, state, mut opts) =
            staged_updater("cmd-spawn", &key, Some("echoeye.service"), runner).await;
        opts.tick_secs = 60;
        let handle = spawn_update_loop(state.clone(), opts);

        let out = tokio::time::timeout(Duration::from_secs(3), state.update_commands().apply(v(TARGET)))
            .await
            .expect("answered before the first tick (60 s)")
            .unwrap();
        assert_eq!(out.state, ReleaseState::Pending, "{}", out.reason);
        assert_eq!(
            restart_calls(&calls, 1).await,
            vec!["echoeye.service".to_string()],
            "restarted after the answer"
        );
        handle.abort();
        cleanup(&[&dir]);
    }

    /// 26. Stage 8a: the spawned loop publishes own `relstat` BEFORE the
    /// first tick (60 s here) — at once, right after `UpdateLoop::new`.
    #[tokio::test]
    async fn loop_spawned_loop_publishes_relstat_before_first_tick() {
        let key = test_key();
        let (runner, _calls) = recording_runner();
        let (dir, state, mut opts) =
            staged_updater("relstat-spawn", &key, Some("echoeye.service"), runner).await;
        opts.tick_secs = 60;
        assert!(state.relstat().is_none(), "nothing is published before the spawn");
        let handle = spawn_update_loop(state.clone(), opts);

        // the publication is the task's first statement: a few scheduler
        // turns are enough, no tick (60 s) and no real pause is involved
        let mut published = state.relstat();
        for _ in 0..20 {
            if published.is_some() {
                break;
            }
            tokio::task::yield_now().await;
            published = state.relstat();
        }
        let rs = published.expect("published before the first tick (60 s)");
        assert_eq!(rs.running, running_version().unwrap(), "running = THIS binary, not the current link");
        assert_eq!(rs.have, vec![v(TARGET), v("0.2.0")], "both releases on disk, newest first");
        assert_eq!(rs.mode, UpdateMode::Auto);
        assert_eq!(rs.wave, 0);
        // the stand's state file is `staged`: no attempt, no reason to wait
        assert_eq!(rs.attempt, None);
        assert_eq!(rs.wait_reason, None);
        // and it rides the snapshot
        assert_eq!(state.snapshot_msg().relstat.as_ref(), Some(&rs));
        handle.abort();
        cleanup(&[&dir]);
    }

    /// 27. Stage 8a: a state without a persist dir (tests, embeddings) has
    /// nothing to publish — `publish_relstat` is a no-op, no error either.
    #[test]
    fn loop_publish_relstat_without_persist_dir_is_a_noop() {
        let state = Arc::new(NodeState::new(NetworkConfig::bootstrap(SECRET.into(), "no-dir".into())));
        let opts = UpdateLoopOptions {
            tick_secs: 60,
            jitter_max_secs: 0,
            peers: no_peers(),
            restart_env: RestartEnv::default(),
            restart: default_restart_runner(),
            legacy_probe: false,
        };
        let update = UpdateLoop::new(state.clone(), opts);
        update.publish_relstat();
        assert!(state.relstat().is_none());
        assert!(state.snapshot_msg().relstat.is_none());
    }

    /// A neighbour's `relstat` view for the source pick (stage 8b): the
    /// given `have`, wave 0 (no effect on the wave gate), nothing else.
    fn peer_with(node: &str, have: Vec<semver::Version>) -> PeerRelstat {
        PeerRelstat::new(
            node,
            &NodeReleaseStatus {
                running: v(TARGET),
                have,
                mode: UpdateMode::Auto,
                wave: 0,
                attempt: None,
                wait_reason: None,
            },
        )
    }

    /// 28. Stage 8b: a failed upgrade is ONE `down` event for
    /// `release:<target>` with the tick's reason, delivered to the
    /// recorder's subscribers by the tick wrapper — and nothing else.
    #[tokio::test]
    async fn loop_failed_upgrade_writes_down_event_for_subscribers() {
        use crate::events::EventChange;
        use tokio::sync::mpsc::error::TryRecvError;
        let key = test_key();
        let ann = signed_for(&good_body(), &key);
        let bad1 = source("ev-fail-1", 2, &bad_body()).await;
        let bad2 = source("ev-fail-2", 3, &bad_body()).await;
        let dead_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let mut sources = addrs(&[&bad1, &bad2]);
        sources.push((4, format!("127.0.0.1:{dead_port}")));
        let (dir, state, opts) = updater("ev-fail", &ann, &key, auto_config(), &sources).await;
        saved_state(&dir, ReleaseState::Downloading);
        // The tap is open before the loop exists.
        let mut rx = state.events.lock().unwrap().subscribe();
        let mut update = UpdateLoop::new(state, opts);

        let out = update.tick().await.unwrap();
        assert_eq!(
            (out.before, out.after),
            (ReleaseState::Downloading, ReleaseState::Failed),
            "{}",
            out.reason
        );
        let ev = rx.try_recv().expect("one event for the failed upgrade");
        assert_eq!((ev.change, ev.target.as_str()), (EventChange::Down, "release:0.3.0"));
        assert_eq!(ev.detail, Some(out.reason));
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)), "exactly one event");
        cleanup(&[&dir, &bad1.dir, &bad2.dir]);
    }

    /// 29. Stage 8b: `idle → blocked` by the machine is ONE `down` event
    /// with the tick's reason; a second `try_recv` finds nothing.
    #[tokio::test]
    async fn loop_blocked_by_tick_writes_one_down_event() {
        use crate::events::EventChange;
        use tokio::sync::mpsc::error::TryRecvError;
        let key = test_key();
        let body = good_body();
        let ann = signed_for(&body, &key);
        let src = source("ev-pin", 2, &body).await;
        let cfg_update = UpdateConfig {
            pin: Some(v("0.3.1")),
            ..auto_config()
        };
        let (dir, state, opts) = updater("ev-pin", &ann, &key, cfg_update, &addrs(&[&src])).await;
        let mut rx = state.events.lock().unwrap().subscribe();
        let mut update = UpdateLoop::new(state, opts);

        let out = update.tick().await.unwrap();
        assert_eq!((out.before, out.after), (ReleaseState::Idle, ReleaseState::Blocked));
        let ev = rx.try_recv().expect("one event for the blocked target");
        assert_eq!((ev.change, ev.target.as_str()), (EventChange::Down, "release:0.3.0"));
        assert_eq!(ev.detail, Some(out.reason));
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)), "exactly one event");
        assert_eq!(hits(&src), 0, "no request was made");
        cleanup(&[&dir, &src.dir]);
    }

    /// 30. Stage 8b: the health gate's verdict as an event — a rollback is
    /// `down` with `rolled back: <reason>` (bare `rolled back` for an empty
    /// reason), a pass is `recovered` without detail.
    #[test]
    fn gate_verdict_writes_recovered_or_down_event() {
        use crate::events::{EventChange, EventRecorder};
        let mut r = EventRecorder::new(1);
        let mut rx = r.subscribe();
        record_gate_verdict(&mut r, &v("0.3.0"), false, "gossip 0 ответов за 120 с", 5_000);
        let ev = rx.try_recv().unwrap();
        assert_eq!(
            (ev.change, ev.target.as_str(), ev.at_ms),
            (EventChange::Down, "release:0.3.0", 5_000)
        );
        assert_eq!(ev.detail, Some("rolled back: gossip 0 ответов за 120 с".to_string()));
        record_gate_verdict(&mut r, &v("0.3.0"), true, "", 6_000);
        let ev = rx.try_recv().unwrap();
        assert_eq!(
            (ev.change, ev.target.as_str(), ev.at_ms),
            (EventChange::Recovered, "release:0.3.0", 6_000)
        );
        assert_eq!(ev.detail, None);
        record_gate_verdict(&mut r, &v("0.3.0"), false, "", 7_000);
        assert_eq!(rx.try_recv().unwrap().detail, Some("rolled back".to_string()));
        assert!(rx.try_recv().is_err(), "exactly three events");
    }

    /// 31. Stage 8b: only the neighbours whose `relstat.have` lists the
    /// target are sources (DECISIONS §7): no entry, an empty `have` or an
    /// entry about a node outside the config make no source; the bad list
    /// still removes the candidate.
    #[test]
    fn release_sources_keep_only_peers_that_have_the_target() {
        fn ids(
            state: &NodeState,
            target: &semver::Version,
            peers: &[PeerRelstat],
            bad: &std::collections::HashMap<u32, u64>,
        ) -> Vec<u32> {
            release_sources(state, target, peers, bad, 1_000)
                .into_iter()
                .map(|s| s.id)
                .collect()
        }
        let mut cfg = NetworkConfig::bootstrap(SECRET.into(), "pick".into());
        cfg.self_id = 1;
        cfg.nodes[0].id = 1;
        for id in [2, 3, 4] {
            cfg.nodes.push(NodeEntry {
                id,
                name: format!("n{id}"),
                public_key: None,
                address: Some(format!("10.0.0.{id}:7000")),
                ssh: None,
            });
        }
        cfg.recompute_hash();
        let state = NodeState::new(cfg);
        let target = v(TARGET);
        let none = std::collections::HashMap::new();
        let peers = vec![
            peer_with("2", vec![v(TARGET)]),
            peer_with("3", vec![]),
            peer_with("9", vec![v(TARGET)]),
        ];
        assert_eq!(
            ids(&state, &target, &peers, &none),
            vec![2],
            "2 has the target; 3 has an empty have, 4 has no entry, 9 is not in the config"
        );
        assert!(ids(&state, &target, &[], &none).is_empty(), "no relstat at all — no sources");
        let mut bad = std::collections::HashMap::new();
        bad.insert(2u32, 1_060u64);
        assert!(
            ids(&state, &target, &peers, &bad).is_empty(),
            "the bad list removes the only candidate"
        );
    }

    /// 32. Stage 8b: of three live sources the round asks only the one
    /// whose `relstat.have` lists the target — no entry or an empty `have`
    /// means no request at all; the file still lands.
    #[tokio::test]
    async fn loop_tick_only_peers_with_target_in_have_are_asked() {
        let key = test_key();
        let body = good_body();
        let ann = signed_for(&body, &key);
        let a = source("have-a", 2, &body).await;
        let b = source("have-b", 3, &body).await;
        let c = source("have-c", 4, &body).await;
        let (dir, state, mut opts) =
            updater("have", &ann, &key, auto_config(), &addrs(&[&a, &b, &c])).await;
        // A: no relstat entry, B: `have` without the target, C: has it.
        opts.peers = Arc::new(move || {
            vec![peer_with("3", vec![]), peer_with("4", vec![v(TARGET)])]
        });
        saved_state(&dir, ReleaseState::Downloading);
        let mut update = UpdateLoop::new(state, opts);

        let out = update.tick().await.unwrap();
        assert_eq!(
            (out.before, out.after),
            (ReleaseState::Downloading, ReleaseState::Staged),
            "{}",
            out.reason
        );
        assert_eq!(hits(&c), 1, "the only neighbour that has the target is asked");
        assert_eq!((hits(&a), hits(&b)), (0, 0), "no entry or no target — no request");
        assert_eq!(std::fs::read(staged_file(&dir)).unwrap(), body, "the bytes as served");
        cleanup(&[&dir, &a.dir, &b.dir, &c.dir]);
    }

    /// 33. Stage 8b: no neighbour has the target → no source, nobody is
    /// asked, nothing is downloaded, the machine goes `downloading →
    /// waiting` with the «нет источника» reason.
    #[tokio::test]
    async fn loop_tick_no_peer_has_target_waits_without_asking() {
        let key = test_key();
        let body = good_body();
        let ann = signed_for(&body, &key);
        let a = source("none-a", 2, &body).await;
        let b = source("none-b", 3, &body).await;
        let (dir, state, mut opts) =
            updater("none", &ann, &key, auto_config(), &addrs(&[&a, &b])).await;
        opts.peers = Arc::new(move || vec![peer_with("2", vec![]), peer_with("3", vec![])]);
        saved_state(&dir, ReleaseState::Downloading);
        let mut update = UpdateLoop::new(state, opts);

        let out = update.tick().await.unwrap();
        assert_eq!(
            (out.before, out.after),
            (ReleaseState::Downloading, ReleaseState::Waiting),
            "{}",
            out.reason
        );
        assert!(out.reason.starts_with("нет источника:"), "{}", out.reason);
        assert_eq!((hits(&a), hits(&b)), (0, 0), "nobody is asked");
        assert!(!staged_file(&dir).exists(), "nothing downloaded");
        cleanup(&[&dir, &a.dir, &b.dir]);
    }

    /// 8d: fake `/api/health` on 127.0.0.1:0 (the `gate_tests` pattern):
    /// answers `code` with `body` verbatim. Returns `host:port`.
    async fn spawn_fake_health(code: u16, body: &'static str) -> String {
        let routes = axum::Router::new().route(
            "/api/health",
            axum::routing::get(move || async move {
                (axum::http::StatusCode::from_u16(code).unwrap(), body)
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
        format!("127.0.0.1:{}", addr.port())
    }

    /// 8d: the next ask skips this node, nodes with a fresh `relstat`, NAT
    /// nodes and the ones asked within the TTL; round-robin from `last`.
    #[test]
    fn pick_legacy_target_round_robin_over_dialable_unknown_nodes() {
        let nodes = vec![
            (1, Some("127.0.0.1:1".to_string())),
            (2, Some("127.0.0.1:2".to_string())),
            (3, None),
            (4, Some("127.0.0.1:4".to_string())),
            (5, Some("127.0.0.1:5".to_string())),
            (6, Some("127.0.0.1:6".to_string())),
        ];
        let known: std::collections::HashSet<u32> = [4].into_iter().collect();
        let cache: std::collections::HashMap<u32, crate::transport::LegacyVersionEntry> = [(
            5,
            crate::transport::LegacyVersionEntry { version: None, at_ms: 0 },
        )]
        .into_iter()
        .collect();
        let pick = |last: Option<u32>| {
            UpdateLoop::pick_legacy_target(&nodes, 1, &known, &cache, last).map(|(id, _)| id)
        };
        assert_eq!(pick(None), Some(2), "1 = self, 3 = NAT, 4 = known, 5 = asked");
        assert_eq!(pick(Some(2)), Some(6));
        assert_eq!(pick(Some(6)), Some(2), "wraps to the smallest");
        assert_eq!(pick(Some(5)), Some(6));
    }

    /// 8d: a tick asks at most ONE legacy node; the answer lands in the table
    /// and the report («0.2.0 (legacy)»); a body without a version is a
    /// `None` marker (no re-ask within the TTL); NAT and known nodes are
    /// never asked.
    #[tokio::test]
    async fn loop_clarifies_one_legacy_node_per_tick() {
        let ok = spawn_fake_health(200, r#"{"status":"ok","version":"0.2.0","node":"n2"}"#).await;
        let no_version = spawn_fake_health(500, r#"{"status":"fail"}"#).await;
        let dir = tmpdir("legacy-clarify");
        let mut cfg = NetworkConfig::bootstrap(SECRET.into(), "legacy-clarify".into());
        for (id, addr) in [(2u32, ok.as_str()), (4, no_version.as_str())] {
            cfg.nodes.push(NodeEntry {
                id,
                name: format!("legacy-{id}"),
                public_key: None,
                address: Some(addr.to_string()),
                ssh: None,
            });
        }
        cfg.nodes.push(NodeEntry { id: 3, name: "nat".into(), public_key: None, address: None, ssh: None });
        cfg.nodes.push(NodeEntry {
            id: 5,
            name: "known".into(),
            public_key: None,
            address: Some("127.0.0.1:9".to_string()),
            ssh: None,
        });
        cfg.recompute_hash();
        let state = Arc::new(NodeState::with_persist(cfg, dir.join("network.toml")));
        let known = NodeReleaseStatus {
            running: v("0.3.0"),
            have: vec![],
            mode: UpdateMode::Auto,
            wave: 0,
            attempt: None,
            wait_reason: None,
        };
        // The report reads the daemon's relstat table, not the loop's peer
        // source: seed node 5 the way gossip does.
        state.apply_relstat(5, Some(&known));
        let peers: Vec<PeerRelstat> = vec![PeerRelstat::new("5".to_string(), &known)];
        let opts = UpdateLoopOptions {
            tick_secs: 1,
            jitter_max_secs: 0,
            peers: Arc::new(move || peers.clone()),
            restart_env: RestartEnv::default(),
            restart: default_restart_runner(),
            legacy_probe: true,
        };
        let mut update = UpdateLoop::new(state.clone(), opts);
        let table = |state: &Arc<NodeState>| {
            state.legacy_version_entries(crate::checks::chrono_pseudo::Ts::now().unix_ms())
        };
        update.tick().await.unwrap();
        let after1 = table(&state);
        assert_eq!(after1.len(), 1, "one node per tick: {after1:?}");
        assert_eq!(after1[&2].version.as_deref(), Some("0.2.0"));
        update.tick().await.unwrap();
        let after2 = table(&state);
        assert_eq!(after2.len(), 2, "the second legacy node on the second tick: {after2:?}");
        assert_eq!(after2[&4].version, None, "no version in the body = a backoff marker");
        update.tick().await.unwrap();
        assert_eq!(table(&state).len(), 2, "nothing fresh to ask on the third tick");
        let now_ms = crate::checks::chrono_pseudo::Ts::now().unix_ms();
        let report = crate::release::release_report(&state, now_ms, &state.legacy_versions(now_ms));
        let row = |id: u32| report.nodes.iter().find(|r| r.id == id).unwrap();
        assert_eq!(row(2).version, "0.2.0 (legacy)");
        assert_eq!(row(3).version, "legacy (<0.3.0)");
        assert_eq!(row(4).version, "legacy (<0.3.0)");
        assert_eq!(row(5).running, Some(v("0.3.0")), "the known node is not legacy");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// Stage 8c-1 tests: the release status report — own block, `latest`, rows.
#[cfg(test)]
mod report_tests {
    use super::*;
    use std::collections::HashMap;

    /// A parsed version — the test's shorthand.
    fn v(s: &str) -> semver::Version {
        semver::Version::parse(s).unwrap()
    }

    /// A manifest of `version` with the proper `format` and `key_id`,
    /// one platform artifact.
    fn manifest_of(version: &str, key: &SigningKey) -> ReleaseManifest {
        ReleaseManifest {
            format: MANIFEST_FORMAT,
            version: version.into(),
            released_at: "2026-11-28T02:10:00Z".into(),
            key_id: key_id(&key.verifying_key()),
            artifacts: vec![PlatformArtifact {
                target: "x86_64-unknown-linux-musl".into(),
                file: "echoeye".into(),
                size: 7_340_032,
                sha256: "ab".repeat(32),
                min_runner: "0.3.0".into(),
            }],
        }
    }

    /// A signed announce of `version` by `key`.
    fn announce(version: &str, key: &SigningKey) -> ReleaseAnnounce {
        sign_manifest(&manifest_of(version, key), key).unwrap()
    }

    /// `Waiting` with target 0.3.0, previous 0.2.0, reason «жду волну 0» and
    /// the last attempt 0.3.0 rolled back.
    fn waiting_update() -> UpdateState {
        let mut st = UpdateState::new(1000);
        st.state = ReleaseState::Waiting;
        st.target = Some(v("0.3.0"));
        st.previous = Some(v("0.2.0"));
        st.reason = "жду волну 0".into();
        st.last_attempt = Some(AttemptRecord {
            version: v("0.3.0"),
            outcome: AttemptOutcome::RolledBack,
            reason: "gate failed".into(),
            at: 1000,
        });
        st
    }

    /// A neighbour's view, as `NodeState::peer_relstats` builds it.
    fn peer(
        node: &str,
        running: &str,
        have: &[&str],
        attempt: Option<(&str, AttemptOutcome)>,
        wait_reason: Option<&str>,
    ) -> PeerRelstat {
        PeerRelstat::new(
            node,
            &NodeReleaseStatus {
                running: v(running),
                have: have.iter().map(|s| v(s)).collect(),
                mode: UpdateMode::Auto,
                wave: 0,
                attempt: attempt.map(|(ver, outcome)| NodeAttempt {
                    version: v(ver),
                    outcome,
                }),
                wait_reason: wait_reason.map(str::to_string),
            },
        )
    }

    /// Own block of an idle node running `running`, nothing else known.
    fn own_running(running: &str, latest: Option<&str>) -> ReleaseOwnBlock {
        let rs = NodeReleaseStatus {
            running: v(running),
            have: vec![v(running)],
            mode: UpdateMode::Auto,
            wave: 0,
            attempt: None,
            wait_reason: None,
        };
        let latest = latest.map(v);
        own_release_block(&rs, &UpdateState::new(0), latest.as_ref(), None)
    }

    /// 1. The own block is `relstat` (running/have/mode/wave/attempt/
    ///    wait_reason) plus the state file (state/target/previous/pending),
    ///    `latest` and `key_id` passed through — all 12 fields.
    #[test]
    fn own_release_block_mirrors_relstat_and_update_state() {
        let st = waiting_update();
        let rs = st.relstat(&v("0.2.1"), vec![v("0.2.0"), v("0.2.1")], UpdateMode::Auto, 1);
        let latest = v("0.3.0");
        let block = own_release_block(&rs, &st, Some(&latest), Some("cafebabe".into()));
        assert_eq!(block.running, v("0.2.1"));
        assert_eq!(block.latest, Some(latest));
        assert_eq!(block.state, ReleaseState::Waiting);
        assert_eq!(block.target, Some(v("0.3.0")));
        assert_eq!(block.previous, Some(v("0.2.0")));
        assert_eq!(block.pending, None);
        assert_eq!(block.mode, UpdateMode::Auto);
        assert_eq!(block.wave, 1);
        assert_eq!(block.have, vec![v("0.2.0"), v("0.2.1")]);
        assert_eq!(
            block.attempt,
            Some(NodeAttempt {
                version: v("0.3.0"),
                outcome: AttemptOutcome::RolledBack,
            })
        );
        assert_eq!(block.wait_reason.as_deref(), Some("жду волну 0"));
        assert_eq!(block.key_id.as_deref(), Some("cafebabe"));
    }

    /// 2. A fresh state and no release known: `Idle`, every optional
    ///    field of the block is `None`.
    #[test]
    fn own_release_block_without_release_has_nulls() {
        let st = UpdateState::new(0);
        let rs = st.relstat(&v("0.2.1"), vec![], UpdateMode::Manual, 0);
        let block = own_release_block(&rs, &st, None, None);
        assert_eq!(block.state, ReleaseState::Idle);
        assert_eq!(block.running, v("0.2.1"));
        assert!(block.latest.is_none());
        assert!(block.target.is_none());
        assert!(block.previous.is_none());
        assert!(block.pending.is_none());
        assert!(block.attempt.is_none());
        assert!(block.wait_reason.is_none());
        assert!(block.key_id.is_none());
    }

    /// 3. `latest` is the version of a valid announce only: nothing known,
    ///    a foreign signature or a foreign `format` give `None`; a dev build
    ///    (no baked key) takes the unsigned payload with the right format.
    #[test]
    fn latest_release_version_reads_only_a_valid_announce() {
        assert_eq!(latest_release_version(None, None), None);
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let pubkey = key.verifying_key();
        let good = announce("0.3.0", &key);
        assert_eq!(latest_release_version(Some(&good), Some(&pubkey)), Some(v("0.3.0")));
        assert_eq!(latest_release_version(Some(&good), None), Some(v("0.3.0")), "dev build");

        let foreign = announce("0.3.0", &SigningKey::from_bytes(&[9u8; 32]));
        assert_eq!(
            latest_release_version(Some(&foreign), Some(&pubkey)),
            None,
            "foreign signature"
        );

        let broken = ReleaseAnnounce {
            payload: "{not json".into(),
            sig: String::new(),
        };
        assert_eq!(latest_release_version(Some(&broken), None), None, "not json");

        let mut wrong_format = manifest_of("0.3.0", &key);
        wrong_format.format += 1;
        let wrong = ReleaseAnnounce {
            payload: wrong_format.to_payload().unwrap(),
            sig: String::new(),
        };
        assert_eq!(latest_release_version(Some(&wrong), None), None, "foreign format");
        assert_eq!(
            latest_release_version(Some(&wrong), Some(&pubkey)),
            None,
            "foreign format with a key"
        );
    }

    /// 4. Rows come from `nodes` by id: the own row from `own`, a peer's
    ///    from its relstat, a node without one is legacy; `behind` and
    ///    `failed` are counted, "waits" is the non-empty `wait_reason`.
    #[test]
    fn report_rows_mark_behind_failed_and_waiting() {
        let latest = v("0.3.0");
        let nodes: Vec<(u32, String)> = (1..=5).map(|i| (i, format!("n{i}"))).collect();
        let own = own_running("0.3.0", Some("0.3.0"));
        let peers = vec![
            peer("2", "0.2.1", &["0.2.0", "0.2.1"], None, None),
            peer(
                "3",
                "0.3.0",
                &["0.3.0"],
                Some(("0.3.0", AttemptOutcome::RolledBack)),
                None,
            ),
            peer("4", "0.2.1", &["0.2.1"], None, Some("жду волну 0")),
        ];
        let report =
            build_release_report(&nodes, 1, Some(&own), &peers, Some(&latest), &HashMap::new());
        assert_eq!(report.latest, Some(latest.clone()));
        let ids: Vec<u32> = report.nodes.iter().map(|r| r.id).collect();
        assert_eq!(ids, vec![1, 2, 3, 4, 5], "a row per node, by id");
        let row = |id: u32| report.nodes.iter().find(|r| r.id == id).cloned().unwrap();

        assert!(row(1).is_self, "the own row is marked");
        assert!(!row(1).behind && !row(1).failed, "self runs latest");

        assert!(row(2).behind && !row(2).failed, "older than latest");
        assert_eq!(row(2).version, "0.2.1");
        assert_eq!(row(2).have, vec![v("0.2.0"), v("0.2.1")]);
        assert_eq!(row(2).mode, Some(UpdateMode::Auto));

        assert!(
            row(3).failed && !row(3).behind,
            "runs latest, but the attempt on it rolled back"
        );
        assert_eq!(
            row(3).attempt,
            Some(NodeAttempt {
                version: v("0.3.0"),
                outcome: AttemptOutcome::RolledBack,
            })
        );

        assert!(row(4).behind);
        assert_eq!(row(4).wait_reason.as_deref(), Some("жду волну 0"), "waits");

        assert!(row(5).legacy, "in the config, sent no relstat");
        assert_eq!(row(5).version, "legacy (<0.3.0)");
        assert_eq!(row(5).running, None);
        assert!(row(5).behind, "an unknown version is behind a known latest");
        assert_eq!((row(5).mode, row(5).wave, row(5).attempt, row(5).wait_reason), (None, None, None, None));

        assert_eq!((report.behind_count, report.failed_count), (3, 1));
    }

    /// 5. A legacy node with a clarified version (stage 8d's map) shows it
    ///    as `"<v> (legacy)"`; an unparsable clarification is as good as none.
    #[test]
    fn report_legacy_row_with_clarified_version_shows_it() {
        let nodes: Vec<(u32, String)> = vec![(1, "one".into()), (7, "seven".into())];
        let own = own_running("0.3.0", Some("0.3.0"));
        let latest = v("0.3.0");
        let clarified: HashMap<u32, String> = [(7, "0.2.0".to_string())].into_iter().collect();
        let report = build_release_report(&nodes, 1, Some(&own), &[], Some(&latest), &clarified);
        let seven = &report.nodes[1];
        assert_eq!(seven.id, 7);
        assert!(seven.legacy);
        assert_eq!(seven.running, Some(v("0.2.0")));
        assert_eq!(seven.version, "0.2.0 (legacy)");
        assert!(seven.behind, "0.2.0 is behind 0.3.0");
        assert!(!seven.failed);

        let broken: HashMap<u32, String> = [(7, "?".to_string())].into_iter().collect();
        let report = build_release_report(&nodes, 1, Some(&own), &[], Some(&latest), &broken);
        let seven = &report.nodes[1];
        assert!(seven.legacy);
        assert_eq!(seven.running, None);
        assert_eq!(seven.version, "legacy (<0.3.0)");
    }

    /// 6. No `latest` known → nobody is behind or failed, whatever the
    ///    attempts and legacy nodes are; both counters are zero.
    #[test]
    fn report_without_latest_marks_nobody_behind_or_failed() {
        let nodes: Vec<(u32, String)> =
            vec![(1, "one".into()), (2, "two".into()), (3, "three".into())];
        let own = own_running("0.3.0", None);
        let peers = vec![peer(
            "2",
            "0.2.0",
            &[],
            Some(("0.3.0", AttemptOutcome::Failed)),
            None,
        )];
        let report = build_release_report(&nodes, 1, Some(&own), &peers, None, &HashMap::new());
        assert_eq!(report.latest, None);
        assert_eq!(report.nodes.len(), 3);
        assert!(report.nodes.iter().all(|r| !r.behind && !r.failed));
        assert_eq!((report.behind_count, report.failed_count), (0, 0));
    }

    /// 7. A relstat of a node missing from the config gives no row; without
    ///    an own block the own node has no row either and `own` stays `None`.
    #[test]
    fn report_skips_relstat_of_nodes_not_in_config_and_self_row_without_own() {
        let nodes: Vec<(u32, String)> = vec![(1, "one".into())];
        let latest = v("0.3.0");
        let peers = vec![peer("9", "0.2.0", &[], None, None)];
        let own = own_running("0.3.0", Some("0.3.0"));
        let report =
            build_release_report(&nodes, 1, Some(&own), &peers, Some(&latest), &HashMap::new());
        assert_eq!(report.nodes.len(), 1, "node 9 is not in the config");
        assert_eq!(report.nodes[0].id, 1);
        assert_eq!(report.own, Some(own));

        let report = build_release_report(&nodes, 1, None, &peers, Some(&latest), &HashMap::new());
        assert!(report.nodes.is_empty(), "no own block → no own row");
        assert_eq!(report.own, None);
        assert_eq!((report.behind_count, report.failed_count), (0, 0));
    }

    /// 8. On the wire every version is a string, the enums are kebab-case /
    ///    lowercase, `None` is `null` (always 12 keys in `own`), counts are
    ///    numbers.
    #[test]
    fn report_serializes_versions_as_strings() {
        let st = waiting_update();
        let rs = st.relstat(&v("0.3.0"), vec![v("0.2.1"), v("0.3.0")], UpdateMode::Auto, 1);
        let latest = v("0.3.0");
        let own = own_release_block(&rs, &st, Some(&latest), Some("cafebabe".into()));
        let nodes: Vec<(u32, String)> = vec![(1, "one".into()), (2, "two".into())];
        let peers = vec![peer("2", "0.2.1", &[], None, None)];
        let report =
            build_release_report(&nodes, 1, Some(&own), &peers, Some(&latest), &HashMap::new());
        let json = serde_json::to_value(&report).unwrap();

        assert_eq!(json["latest"], "0.3.0");
        assert_eq!(json["behind_count"], 1);
        // The own row counts too: its last attempt on `latest` (0.3.0) rolled back.
        assert_eq!(json["failed_count"], 1);
        assert_eq!(json["nodes"][0]["running"], "0.3.0");
        assert_eq!(json["nodes"][0]["is_self"], true);
        assert_eq!(json["nodes"][0]["attempt"]["outcome"], "rolled-back");
        assert_eq!(json["nodes"][0]["attempt"]["version"], "0.3.0");
        assert_eq!(json["nodes"][1]["running"], "0.2.1");
        assert_eq!(json["nodes"][1]["have"], serde_json::json!([]));
        assert_eq!(json["nodes"][1]["attempt"], serde_json::Value::Null);

        assert_eq!(json["own"]["state"], "waiting");
        assert_eq!(json["own"]["mode"], "auto");
        assert_eq!(json["own"]["latest"], "0.3.0");
        assert_eq!(json["own"]["target"], "0.3.0");
        assert_eq!(json["own"]["previous"], "0.2.0");
        assert_eq!(json["own"]["pending"], serde_json::Value::Null);
        assert_eq!(json["own"]["key_id"], "cafebabe");
        assert_eq!(json["own"]["wait_reason"], "жду волну 0");
        assert_eq!(json["own"]["have"], serde_json::json!(["0.2.1", "0.3.0"]));
        let mut keys: Vec<String> = json["own"].as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "attempt", "have", "key_id", "latest", "mode", "pending", "previous", "running",
                "state", "target", "wait_reason", "wave",
            ]
        );
    }
}

#[cfg(test)]
mod publish_tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ee-publish-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn mode_of(path: &Path) -> u32 {
        std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(path).unwrap().permissions())
    }

    /// A stand-in for a built binary: executable bytes on disk.
    fn fake_artifact(dir: &Path, body: &[u8]) -> PathBuf {
        let p = dir.join("artifact-bin");
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    #[test]
    fn release_key_file_is_private_round_trips_and_never_overwrites() {
        let dir = tmpdir("key");
        let path = dir.join("keys").join("release.key");
        let key: SigningKey = generate_release_key();

        let pubkey_hex = write_release_key_file(&path, &key).unwrap();
        assert_eq!(pubkey_hex, hex::encode(key.verifying_key().to_bytes()));
        assert_eq!(pubkey_hex.len(), 64);
        assert_eq!(mode_of(&path) & 0o777, 0o600);
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text, hex::encode(key.to_bytes()));
        assert_ne!(text, pubkey_hex, "the file is the seed, the return value the pubkey");
        assert_eq!(load_release_key(&path).unwrap().to_bytes(), key.to_bytes());

        // A second keygen over the same path is refused and leaves the file intact.
        let err = write_release_key_file(&path, &generate_release_key()).unwrap_err();
        assert!(format!("{err:#}").contains("refusing to overwrite"), "{err:#}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        assert!(!PathBuf::from(format!("{}.tmp", path.display())).exists());

        // Too open, not a regular file, not hex, missing: every one is refused.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = load_release_key(&path).unwrap_err();
        assert!(format!("{err:#}").contains("too open"), "{err:#}");
        assert!(load_release_key(&dir).is_err());
        let junk = dir.join("junk.key");
        std::fs::write(&junk, "not-hex").unwrap();
        std::fs::set_permissions(&junk, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_release_key(&junk).is_err());
        assert!(load_release_key(&dir.join("missing.key")).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_release_key_path_lives_under_home() {
        let p = default_release_key_path().unwrap();
        let home = std::env::var_os("HOME").unwrap();
        assert_eq!(p, PathBuf::from(home).join(RELEASE_KEY_DEFAULT_RELATIVE));
        assert!(p.ends_with(".config/echoeye/release.key"));
    }

    #[test]
    fn unix_to_rfc3339_known_instants() {
        assert_eq!(unix_to_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(unix_to_rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(unix_to_rfc3339(1_700_000_000), "2023-11-14T22:13:20Z");
    }

    #[test]
    fn publish_local_seeds_the_file_and_signs_the_manifest() {
        let dir = tmpdir("seed");
        let body: &[u8] = b"#!/bin/sh\necho fake echoeye\n";
        let artifact = fake_artifact(&dir, body);
        let key = generate_release_key();
        let other = generate_release_key();
        let target = current_target();

        assert!(hash_file(&dir.join("nope")).is_err());
        let empty = dir.join("empty");
        std::fs::write(&empty, b"").unwrap();
        assert!(publish_local(&dir, &empty, "0.3.0", &key, &target, "0.3.0").is_err());
        assert!(publish_local(&dir, &artifact, "not-semver", &key, &target, "0.3.0").is_err());
        assert!(publish_local(&dir, &artifact, "0.3.0", &key, "x/y", "0.3.0").is_err());
        assert!(!dir.join("releases").exists(), "a refused publish seeds nothing");

        let released = publish_local(&dir, &artifact, "0.3.0", &key, &target, "0.3.0").unwrap();
        let m = &released.manifest;
        assert_eq!(m.format, MANIFEST_FORMAT);
        assert_eq!(m.version, "0.3.0");
        assert_eq!(m.key_id, key_id(&key.verifying_key()));
        assert_eq!(m.released_at.len(), 20);
        assert!(m.released_at.ends_with('Z'));
        assert_eq!(m.artifacts.len(), 1);
        let a = &m.artifacts[0];
        assert_eq!(a.target, target);
        assert_eq!(a.file, RELEASE_BIN_DEFAULT);
        assert_eq!(a.size, body.len() as u64);
        assert_eq!(a.sha256, hex::encode(Sha256::digest(body)));
        assert_eq!(a.min_runner, "0.3.0");

        // The envelope verifies with the publisher's key and with nobody else's.
        let parsed = verify_manifest(&released.announce.payload, &released.announce.sig, Some(&key.verifying_key())).unwrap();
        assert_eq!(&parsed, m);
        assert!(verify_manifest(&released.announce.payload, &released.announce.sig, Some(&other.verifying_key())).is_err());

        // The copy is where the seed daemon and the neighbours look for it.
        let expected = dir.join("releases").join("0.3.0").join("echoeye");
        assert_eq!(released.file, expected);
        assert_eq!(std::fs::read(&expected).unwrap(), body);
        assert_ne!(mode_of(&expected) & 0o111, 0);
        assert!(!dir.join("releases").join("0.3.0").join("echoeye.seed.tmp").exists());

        // The daemon-side check passes on the copy and fails once it is damaged.
        assert_eq!(check_seeded_file(&dir, m).unwrap(), expected);
        std::fs::write(&expected, b"damaged").unwrap();
        let err = check_seeded_file(&dir, m).unwrap_err();
        assert!(format!("{err:#}").contains("wrong size"), "{err:#}");

        // A manifest for another platform names nothing this node can check.
        let foreign = publish_local(&dir, &artifact, "0.3.1", &key, "aarch64-unknown-linux-musl", "0.3.0").unwrap();
        let err = check_seeded_file(&dir, &foreign.manifest).unwrap_err();
        assert!(format!("{err:#}").contains("no artifact for"), "{err:#}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
