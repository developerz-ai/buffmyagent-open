//! The conformance app as one file.
//!
//! Started from its sources, Bun loads about a thousand modules. On a fresh Windows runner the first
//! start took 2.5 to 3.9 s that way, and twice over the 20 s a test waits for it (2026-12-25).
//! From one file it takes a tenth of a second.

use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;

pub fn app_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/conformance/app")
}

/// Runs `bun` in the app's folder to its end.
fn bun(args: &[&str]) {
    let status = Command::new("bun")
        .args(args)
        .current_dir(app_dir())
        .status()
        .expect("bun is required for the conformance tests: run bin/setup");
    assert!(
        status.success(),
        "bun {args:?} failed in tests/conformance/app"
    );
}

/// The app, installed and bundled once per test process, so `cargo test` needs nothing first.
pub fn file() -> &'static str {
    static FILE: OnceLock<String> = OnceLock::new();
    FILE.get_or_init(|| {
        bun(&["install", "--frozen-lockfile", "--silent"]);
        let dir = env!("CARGO_TARGET_TMPDIR");
        let file = format!("{dir}/conformance-{}.js", std::process::id());
        bun(&["build", "server.ts", "--target=bun", "--outfile", &file]);
        file
    })
}
