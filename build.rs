// build.rs — the release-profile guard of binary-releases (DECISIONS §6, §7, §11).
//
// The release pubkey reaches the binary through
// `option_env!("ECHOEYE_RELEASE_PUBKEY")` (src/release.rs). A release build
// WITHOUT a key would be a node that can never update (`blocked: no release
// key`), so here it is a build error — unless the operator says so explicitly
// with `ECHOEYE_ALLOW_UNSIGNED_BUILD=1` (the stand runs one such node on
// purpose: scenario 6 of DECISIONS §11). Dev and test builds are untouched:
// no key, fail-closed at runtime.
//
// `ECHOEYE_TEST_FAIL` is the stand's failure insert (DECISIONS §11, the
// `option_env!` in src/testfail.rs): unset in every dev, test and
// production build — the insert is compiled to a comparison with `None`.
//
// All three variables are declared with `rerun-if-env-changed`: a rebuild
// with another key re-runs this script and recompiles the crate (checked on
// cargo 1.99.1). build-release.sh does not rely on that alone — it checks
// the finished artifact for the key.

use std::env;
use std::process::exit;

fn main() {
    println!("cargo:rerun-if-env-changed=ECHOEYE_RELEASE_PUBKEY");
    println!("cargo:rerun-if-env-changed=ECHOEYE_ALLOW_UNSIGNED_BUILD");
    println!("cargo:rerun-if-env-changed=ECHOEYE_TEST_FAIL");

    match var("ECHOEYE_RELEASE_PUBKEY").as_deref() {
        Some(hex) if !is_pubkey(hex) => {
            die("ECHOEYE_RELEASE_PUBKEY must be 64 hex chars: \
                 the public key printed by `echoeye release keygen`");
        }
        Some(_) => {}
        None if !is_release_profile() => {}
        None if var("ECHOEYE_ALLOW_UNSIGNED_BUILD").as_deref() != Some("1") => {
            die("release build without a release key: set ECHOEYE_RELEASE_PUBKEY \
                 (build-release.sh does it) or ECHOEYE_ALLOW_UNSIGNED_BUILD=1 for a node \
                 that must never update (stand scenario 6, DECISIONS §11)");
        }
        None => {
            println!("cargo:warning=echoeye: built WITHOUT a release key \
                      (ECHOEYE_ALLOW_UNSIGNED_BUILD=1): this node can never install a release");
        }
    }
}

/// The variable as the operator meant it: trimmed, ASCII-lower-cased, empty = unset.
fn var(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty())
}

/// Cargo sets `PROFILE` to `release` for every release-like profile, `debug` otherwise.
fn is_release_profile() -> bool {
    env::var("PROFILE").as_deref() == Ok("release")
}

/// 64 hex chars = 32 bytes = an ed25519 public key (see `parse_pubkey` in src/release.rs).
fn is_pubkey(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn die(message: &str) -> ! {
    eprintln!("build.rs: {message}");
    exit(1);
}
