//! The binary these tests drive is `bins/helper/src/main.rs` built under another name: its
//! dependencies must stay `bins/helper`'s, or it is not the binary that ships. The library's
//! hostile peers (slice 17) and the managed vault's harness (slice 25) add exactly
//! [`LIBRARY_ONLY`], which the binary never names.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

/// What the library adds to the binary's list.
const LIBRARY_ONLY: [&str; 13] = [
    // Slice 17: hostile TLS peers, and a gzip answer.
    "flate2",
    "rustls",
    "tokio-rustls",
    // Slice 25: `bma_sidecar::testing` and the managed vault's attacker helpers.
    "axum",
    "base64",
    "bma-keysvc",
    "bma-managed",
    "bma-sidecar",
    "bma-types",
    "bma-vault",
    "hex",
    "http",
    "serde_json",
];

fn dependencies(manifest: &str) -> Vec<String> {
    let mut names: Vec<String> = manifest
        .split("\n[dependencies]\n")
        .nth(1)
        .unwrap()
        .split("\n[")
        .next()
        .unwrap()
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.split('=').next().unwrap().trim().to_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn the_binary_has_the_helpers_dependencies() {
    let helper = include_str!("../../../bins/helper/Cargo.toml");
    let here = include_str!("../Cargo.toml");
    assert!(here.contains("path = \"../../bins/helper/src/main.rs\""));
    let mut want = dependencies(helper);
    want.extend(LIBRARY_ONLY.map(str::to_owned));
    want.sort();
    assert_eq!(dependencies(here), want);
}
