//! What a hostile server cannot make the helper hold: requests it sends are refused through a
//! bounded queue (a server that floods them is marked broken and stopped), and the tool list kept
//! across `tools/list` pages has a byte cap.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Servers are counted and cleaned up through `/proc` (tests/support/procs.rs), and bma-proc's
// supervision is proven on Linux only (no /proc on macOS, no spawner on Windows yet).
#![cfg(target_os = "linux")]

mod support;

use std::time::Duration;

use bma_types::Code;
use support::procs::{in_session, until};
use support::*;

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_floods_requests_is_marked_broken_and_stopped() {
    let mut world = World::new();
    let server = world.binary("normal");
    let refused = world
        .send(
            "mcp.call",
            call_body(CONNECTION, server.clone(), "ask_flood"),
        )
        .await
        .unwrap_err();
    assert_eq!(
        (refused.code, refused.cause.as_deref()),
        (Code::HelperOffline, Some("outcome_unknown")),
        "the call was written before the flood"
    );
    let pid = world.mcp.servers()[0].pid();
    assert!(!world.mcp.servers()[0].alive());
    assert!(
        until(Duration::from_secs(5), || in_session(pid).is_empty()).await,
        "the flooding server was not stopped"
    );
    // The connection works again with a fresh server.
    world
        .send("mcp.call", call_body(CONNECTION, server, "hello"))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tool_list_past_its_byte_cap_is_refused() {
    let mut world = World::new();
    let refused = world
        .send("mcp.list", list_body(CONNECTION, world.binary("hugetools")))
        .await
        .unwrap_err();
    assert_eq!(
        (refused.code, refused.cause.as_deref()),
        (Code::HostResponseTooLarge, Some("tools"))
    );
}
