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
