//! A package whose install script writes a marker: the marker is absent by default, the fake
//! `npm` honours `--ignore-scripts`, and the flag is on the argv of every npm step. Only a pin
//! with `install_scripts: true` lets the script run.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Servers are counted and cleaned up through `/proc` (tests/support/procs.rs), and bma-proc's
// supervision is proven on Linux only (no /proc on macOS, no spawner on Windows yet).
#![cfg(target_os = "linux")]

mod support;

use support::npm::NpmFixture;
use support::*;

#[tokio::test(flavor = "multi_thread")]
async fn install_scripts_do_not_run_by_default() {
    let mut world = World::new();
    let fixture = NpmFixture::new(&world);
    let answer = world
        .send(
            "mcp.call",
            call_body(CONNECTION, fixture.server(false), "hello"),
        )
        .await
        .unwrap();
    assert!(
        text_of(&answer).starts_with("hello from"),
        "the package's binary runs under node"
    );
    assert!(!fixture.marker().exists(), "the install script did not run");
    let calls = fixture.calls();
    let ci: Vec<&String> = calls.iter().filter(|c| c.starts_with("ci")).collect();
    assert_eq!(ci.len(), 1, "{calls:?}");
    assert!(
        calls
            .iter()
            .all(|c| c.split(' ').any(|word| word == "--ignore-scripts")),
        "{calls:?}"
    );
    // A second call reuses the cache: no npm step runs again.
    world
        .send("mcp.stop", serde_json::json!({ "connection": CONNECTION }))
        .await
        .unwrap();
    world
        .send(
            "mcp.call",
            call_body(CONNECTION, fixture.server(false), "hello"),
        )
        .await
        .unwrap();
    assert_eq!(fixture.calls().len(), calls.len());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pin_that_allows_install_scripts_lets_them_run() {
    let mut world = World::new();
    let fixture = NpmFixture::new(&world);
    world
        .send("mcp.list", list_body(CONNECTION, fixture.server(true)))
        .await
        .unwrap();
    assert!(fixture.marker().exists());
    let calls = fixture.calls();
    let ci = calls.iter().find(|c| c.starts_with("ci")).unwrap();
    assert!(
        !ci.split(' ').any(|word| word == "--ignore-scripts"),
        "{ci}"
    );
    let lock = calls.iter().find(|c| c.starts_with("install")).unwrap();
    assert!(
        lock.split(' ').any(|word| word == "--ignore-scripts"),
        "the lock step never runs scripts"
    );
}
