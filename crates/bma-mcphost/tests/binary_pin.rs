//! The `binary` runner's pin: a file under a directory the person listed, only its owner may
//! write it, and it is hashed again before every start: a file that changed after it was pinned
//! is refused.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Servers are counted and cleaned up through `/proc` (tests/support/procs.rs), and bma-proc's
// supervision is proven on Linux only (no /proc on macOS, no spawner on Windows yet).
#![cfg(target_os = "linux")]

mod support;

use bma_types::Code;
use serde_json::json;
use support::*;

#[tokio::test(flavor = "multi_thread")]
async fn a_binary_that_changed_after_it_was_pinned_is_refused_at_its_next_start() {
    let mut world = World::new();
    let server = world.binary("normal");
    world
        .send("mcp.call", call_body(CONNECTION, server.clone(), "hello"))
        .await
        .unwrap();
    world
        .send("mcp.stop", json!({ "connection": CONNECTION }))
        .await
        .unwrap();
    let mut bytes = std::fs::read(&world.server).unwrap();
    bytes.extend_from_slice(b"\n# changed\n");
    std::fs::write(&world.server, bytes).unwrap();
    let refused = world
        .send("mcp.call", call_body(CONNECTION, server, "hello"))
        .await
        .unwrap_err();
    assert_eq!(
        (refused.code, refused.cause.as_deref()),
        (Code::HelperMcpUnpinned, Some("integrity_changed"))
    );
    assert!(world.mcp.servers().iter().all(|s| !s.alive()));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_binary_outside_the_listed_directories_or_writable_by_others_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let mut world = World::new();
    let outside = world.dir.path().join("elsewhere/server");
    support::fake::script(&outside, support::fake::SERVER);
    let mut server = world.binary("normal");
    server["package"] = json!(outside.to_str().unwrap());
    let refused = world
        .send("mcp.list", list_body(CONNECTION, server))
        .await
        .unwrap_err();
    assert_eq!(
        (refused.code, refused.cause.as_deref()),
        (Code::HelperPathRefused, Some("binary_not_listed"))
    );
    let resolved = world
        .send(
            "mcp.resolve",
            resolve_body("binary", world.server.to_str().unwrap(), None),
        )
        .await
        .unwrap();
    assert_eq!(resolved["integrity"], json!(world.server_integrity()));
    std::fs::set_permissions(&world.server, std::fs::Permissions::from_mode(0o777)).unwrap();
    let refused = world
        .send("mcp.list", list_body(CONNECTION, world.binary("normal")))
        .await
        .unwrap_err();
    assert_eq!(
        (refused.code, refused.cause.as_deref()),
        (Code::HelperPathRefused, Some("binary_writable"))
    );
}
