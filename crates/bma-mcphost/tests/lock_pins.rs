//! An approved pin binds its transitive dependencies: `mcp.resolve` answers the digest of the
//! full lock, the person approves it with the pin, and an install whose lock hashes to anything
//! else (a dependency moved on the index) is refused before anything is installed. And two
//! writers of `stdio.json` at once never lose each other's change.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Servers are counted and cleaned up through `/proc` (tests/support/procs.rs), and bma-proc's
// supervision is proven on Linux only (no /proc on macOS, no spawner on Windows yet).
#![cfg(target_os = "linux")]

mod support;

use bma_mcphost::local::{self, Approval};
use bma_mcphost::message::ServerSpec;
use bma_mcphost::pin::Runner;
use bma_types::Code;
use serde_json::json;
use support::*;

fn uv(world: &World, other: &str) {
    let uv = support::fake::UV
        .replace("@LOG@", world.dir.path().join("uv.log").to_str().unwrap())
        .replace("@SERVER@", world.server.to_str().unwrap())
        .replace(
            "@LOCKCOPY@",
            world.dir.path().join("lock.txt").to_str().unwrap(),
        )
        .replace("@HASH@", &"ab".repeat(32))
        .replace("@OTHER@", other);
    support::fake::script(&world.fakebin.join("uv"), &uv);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_install_whose_dependencies_moved_is_refused() {
    let mut world = World::strict();
    world.enable_runners();
    uv(&world, &"cd".repeat(32));
    let resolved = world
        .send(
            "mcp.resolve",
            resolve_body("uvx", "example-server==1.0.0", None),
        )
        .await
        .unwrap();
    let lock = resolved["lock"].as_str().unwrap().to_owned();
    assert_eq!(lock.len(), 64);
    let server = json!({
        "runner": "uvx", "package": "example-server", "version": "1.0.0",
        "integrity": format!("sha256:{}", "ab".repeat(32)), "args": ["normal"],
    });
    let spec: ServerSpec = serde_json::from_value(server.clone()).unwrap();
    let approval = Approval::of(CONNECTION.parse().unwrap(), &spec, Some(lock));
    local::add_pin(&world.scope.dirs.enrolment, &approval).unwrap();
    // The index now serves another file of a dependency: the full lock changed.
    uv(&world, &"ef".repeat(32));
    let refused = world
        .send("mcp.list", list_body(CONNECTION, server.clone()))
        .await
        .unwrap_err();
    assert_eq!(
        (refused.code, refused.cause.as_deref()),
        (Code::HelperMcpUnpinned, Some("lock_changed"))
    );
    let calls = std::fs::read_to_string(world.dir.path().join("uv.log")).unwrap();
    assert!(!calls.contains("pip install"), "{calls}");
    // Back to what the person approved: it installs and runs (`mcp.stop` clears the backoff).
    uv(&world, &"cd".repeat(32));
    world
        .send("mcp.stop", json!({ "connection": CONNECTION }))
        .await
        .unwrap();
    world
        .send("mcp.list", list_body(CONNECTION, server))
        .await
        .unwrap();
    // An npx or uvx pin without a lock digest is never written.
    let bare = Approval::of(CONNECTION.parse().unwrap(), &spec, None);
    assert!(local::add_pin(&world.scope.dirs.enrolment, &bare).is_err());
}

#[test]
fn concurrent_writers_never_lose_a_change() {
    let dir = scratch();
    let enrolment = dir.path().join("config");
    std::fs::create_dir_all(&enrolment).unwrap();
    keyed(&enrolment);
    let threads: Vec<_> = (0..16u8)
        .map(|n| {
            let enrolment = enrolment.clone();
            std::thread::spawn(move || {
                let connection = format!("0192f0c0-5555-7000-8000-{n:012x}").parse().unwrap();
                let digest = format!("sha256:{}", "ab".repeat(32));
                let approval = Approval::new(
                    connection,
                    Runner::Binary,
                    "/opt/example/server",
                    "",
                    &digest,
                );
                local::add_pin(&enrolment, &approval).unwrap();
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    assert_eq!(local::Local::load(&enrolment).unwrap().pins().len(), 16);
}
