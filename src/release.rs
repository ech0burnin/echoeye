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
}
