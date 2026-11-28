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
}
