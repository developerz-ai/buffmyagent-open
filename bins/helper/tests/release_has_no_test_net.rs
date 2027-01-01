//! A release build cannot be pointed at a fake cloud: every read of a `BMA_TEST_*` variable in
//! `src/main.rs` and `src/installed.rs` sits in a function compiled only with `debug_assertions`, and
//! `bma_daemon::Net::for_tests` itself exists only there, so a release `main.rs` that called it
//! would not compile.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[test]
fn test_settings_are_read_only_in_debug_builds() {
    gated(include_str!("../src/main.rs"));
    gated(include_str!("../src/installed.rs"));
    let daemon = include_str!("../../../crates/bma-daemon/src/net.rs");
    let for_tests = daemon.find("pub fn for_tests").unwrap();
    assert!(
        daemon[..for_tests]
            .trim_end()
            .ends_with("#[cfg(debug_assertions)]")
    );
}

/// Every read of a `BMA_TEST_*` variable in `main` is in a function of debug builds alone.
fn gated(main: &str) {
    let reads: Vec<usize> = main
        .match_indices("var(\"BMA_TEST_")
        .map(|(at, _)| at)
        .collect();
    assert!(!reads.is_empty(), "the scan sees the reads");
    for at in reads {
        let before = &main[..at];
        let gate = before
            .rfind("#[cfg(debug_assertions)]")
            .expect("a debug-only gate");
        let function = before.rfind("\nfn ").expect("inside a function");
        assert!(
            gate < function,
            "BMA_TEST_ read outside the debug-only function"
        );
        let between = &main[gate..at];
        assert_eq!(
            between.matches("\nfn ").count(),
            1,
            "the gate covers the function that reads it"
        );
    }
}
