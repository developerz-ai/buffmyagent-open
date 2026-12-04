//! A call whose line began to be written and is then cancelled may have reached the server: it
//! answers `X_HELPER_OFFLINE`, cause `outcome_unknown`, never a refusal that reads as "not run"
//! (`105/09`, review round 3).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Servers are counted and cleaned up through `/proc` (tests/support/procs.rs), and bma-proc's
// supervision is proven on Linux only (no /proc on macOS, no spawner on Windows yet).
#![cfg(target_os = "linux")]

mod support;

use std::time::Duration;

use bma_capability::{Cancel, Capability, Ctx};
use bma_types::Code;
use serde_json::json;
use support::*;

#[tokio::test(flavor = "multi_thread")]
async fn a_call_cancelled_mid_write_is_an_unknown_outcome() {
    let mut world = World::new();
    let server = world.binary("deaf");
    world.approve(CONNECTION, &server);
    let mut body = call_body(CONNECTION, server, "hello");
    // Far more than a pipe holds: the write blocks part way, on a server that stopped reading.
    body["arguments"] = json!({ "q": "x".repeat(1 << 20) });
    let (source, cancel) = Cancel::pair();
    let ctx = Ctx {
        scope: &world.scope,
        cancel,
    };
    let call = world
        .mcp
        .handle(&ctx, "mcp.call", body.as_object().unwrap().clone());
    // Cancelled once the server answered initialize and stopped reading (it is `sleep` now): the
    // call's line then goes into a pipe nobody drains. The pause after is for the write to start.
    let deaf = || {
        world.mcp.servers().first().is_some_and(|server| {
            let program = support::procs::program_of(server.pid()).unwrap_or(server.pid());
            std::fs::read_to_string(format!("/proc/{program}/comm"))
                .is_ok_and(|comm| comm.trim() == "sleep")
        })
    };
    let fire = async {
        assert!(support::procs::until(Duration::from_secs(30), deaf).await);
        tokio::time::sleep(Duration::from_millis(300)).await;
        source.cancel();
    };
    let (called, ()) = tokio::join!(call, fire);
    for server in world.mcp.servers() {
        world.cleanup.session(server.pid());
    }
    let refused = called.unwrap_err();
    assert_eq!(
        (refused.code, refused.cause.as_deref()),
        (Code::HelperOffline, Some("outcome_unknown")),
        "{refused:?}"
    );
}
