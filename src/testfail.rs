//! Stand-only failure inserts of binary-releases (DECISIONS §11, remark Г;
//! stage 10c).
//!
//! The stand needs releases that are broken ON PURPOSE: one that dies
//! before the daemon starts (scenario 2, «крах до main») and one that
//! starts but never gets healthy (scenario 3, «гейт не пройден»). Both are
//! the same code as a healthy release with one value baked in at compile
//! time by `option_env!("ECHOEYE_TEST_FAIL")`; build.rs declares the
//! variable with `rerun-if-env-changed`, so a rebuild with another value
//! recompiles the crate.
//!
//! A build without the variable — every dev, test and production build —
//! has no insert: [`before_main`] returns at once and [`gate_passes`] is
//! the plain AND of its three items.

/// The insert of THIS binary: what the compiler saw in the variable.
const BAKED: Option<TestFail> = parse(option_env!("ECHOEYE_TEST_FAIL"));

/// What is broken in this binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestFail {
    /// Panic before the daemon starts ([`before_main`]): the launcher
    /// guard (DECISIONS §5) counts the restarts and puts `current` back.
    BeforeMain,
    /// The daemon starts, `/api/health` answers, but the health gate
    /// never passes ([`gate_passes`]): when the `health_secs` window is
    /// over, the daemon rolls itself back to `previous`.
    Gate,
}

/// The variable as a mode: unset or empty = `None`, `before-main` and
/// `gate` are the two modes, spelled exactly so. `const` on purpose: the
/// baked value is evaluated at compile time, so a typo in the variable is
/// a BUILD error (the panic below) — never a "healthy" stand binary that
/// passes scenario 2 or 3 for nothing. The bytes are compared by hand:
/// matching on `str` is not allowed in a const fn on this toolchain.
pub const fn parse(value: Option<&str>) -> Option<TestFail> {
    match value {
        None => None,
        Some(value) => {
            let bytes = value.as_bytes();
            if same(bytes, b"") {
                None
            } else if same(bytes, b"before-main") {
                Some(TestFail::BeforeMain)
            } else if same(bytes, b"gate") {
                Some(TestFail::Gate)
            } else {
                panic!("ECHOEYE_TEST_FAIL: unknown mode, expected `before-main` or `gate`")
            }
        }
    }
}

/// Byte equality without `PartialEq` (not a const trait on this toolchain).
const fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// The insert baked into THIS binary — `None` in every real build.
pub const fn baked() -> Option<TestFail> {
    BAKED
}

/// First statement of `cli::run`. With the `before-main` insert the
/// process panics before anything of the daemon exists — no config read,
/// no listener, exit code 101 like any panic. Without the insert: returns
/// at once.
pub fn before_main() {
    if baked() == Some(TestFail::BeforeMain) {
        panic!("ECHOEYE_TEST_FAIL = before-main: stand insert, the daemon must not start");
    }
}

/// The health gate's verdict over its three items — the local `/api/health`
/// item was satisfied at least once, the gossip item too (or is not
/// required), `alive_secs` have passed — plus the stand's `gate` insert:
/// with it the gate never passes, whatever the probes say.
pub fn gate_passes(local_seen: bool, gossip_ok: bool, alive_ok: bool) -> bool {
    gate_passes_with(local_seen, gossip_ok, alive_ok, baked())
}

/// [`gate_passes`] with the insert given explicitly — the form the tests
/// drive; `None` is the plain AND.
fn gate_passes_with(
    local_seen: bool,
    gossip_ok: bool,
    alive_ok: bool,
    insert: Option<TestFail>,
) -> bool {
    local_seen && gossip_ok && alive_ok && insert != Some(TestFail::Gate)
}

/// The line the gate's `reason` gets when its deadline ends with the
/// `gate` insert active — so the stand sees WHY the gate failed. `None`
/// without the insert.
pub fn gate_item() -> Option<&'static str> {
    if baked() == Some(TestFail::Gate) {
        Some("стендовая вставка ECHOEYE_TEST_FAIL=gate: гейт не проходит никогда")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::{BAKED, TestFail};

    #[test]
    fn parse_modes() {
        assert_eq!(super::parse(None), None);
        assert_eq!(super::parse(Some("")), None);
        assert_eq!(super::parse(Some("before-main")), Some(TestFail::BeforeMain));
        assert_eq!(super::parse(Some("gate")), Some(TestFail::Gate));
    }

    #[test]
    #[should_panic(expected = "unknown mode")]
    fn parse_unknown_mode_panics() {
        // Baked into a binary, the same value is a build error (BAKED is
        // evaluated at compile time); as a plain call it is a runtime panic.
        super::parse(Some("before_main"));
    }

    #[test]
    fn gate_is_the_plain_and_without_insert() {
        assert!(super::gate_passes_with(true, true, true, None));
        // The `before-main` insert is not the gate's business.
        assert!(super::gate_passes_with(true, true, true, Some(TestFail::BeforeMain)));
        assert!(!super::gate_passes_with(false, true, true, None));
        assert!(!super::gate_passes_with(true, false, true, None));
        assert!(!super::gate_passes_with(true, true, false, None));
    }

    #[test]
    fn gate_insert_never_passes() {
        let cases = [
            (true, true, true),
            (false, true, true),
            (true, false, true),
            (false, false, false),
        ];
        for &(local_seen, gossip_ok, alive_ok) in cases.iter() {
            assert!(!super::gate_passes_with(
                local_seen,
                gossip_ok,
                alive_ok,
                Some(TestFail::Gate)
            ));
        }
    }

    /// `cargo test` runs without the variable: this binary has no insert,
    /// so `before_main` is a no-op and the gate is the plain AND. (The
    /// compile-time side of a typo is checked by the conductor's probe
    /// build, not here.)
    #[test]
    fn test_build_has_no_insert() {
        assert_eq!(BAKED, None);
        assert_eq!(super::baked(), None);
        super::before_main();
        assert!(super::gate_passes(true, true, true));
        assert!(!super::gate_passes(false, true, true));
        assert_eq!(super::gate_item(), None);
    }
}
