//! A server whose program exits while a process it started keeps its stdout open: the run lives
//! on (its trampoline waits for that process), but the server is not alive and is never reused.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Servers are counted and cleaned up through `/proc` (tests/support/procs.rs), and bma-proc's
// supervision is proven on Linux only (no /proc on macOS, no spawner on Windows yet).
#![cfg(target_os = "linux")]

mod support;

use std::time::Duration;

use bma_types::Code;
use serde_json::json;
use support::procs::{pid_in, running, until};
use support::*;

#[tokio::test(flavor = "multi_thread")]
async fn a_server_whose_program_exited_is_not_reused_while_a_leftover_holds_its_stdout() {
    let mut world = World::new();
    let server = world.binary("normal");
    let mut body = call_body(CONNECTION, server.clone(), "abandon");
    body["limits"] = json!({ "deadline_ms": 2000 });
    let refused = world.send("mcp.call", body).await.unwrap_err();
    assert_eq!(
        (refused.code, refused.cause.as_deref()),
        (Code::HelperOffline, Some("outcome_unknown"))
    );
    let old = world.mcp.servers()[0].pid();
    // The program has exited and its trampoline is not dumpable: the one server's working
    // directory is found under the host's state.
    let servers = world.scope.dirs.state.join("mcp/work");
    let mut dirs = std::fs::read_dir(&servers).unwrap().flatten();
    let work = dirs.next().unwrap().path();
    assert!(dirs.next().is_none(), "one server");
    let leftover = pid_in(&work.join("abandoned.pid")).await;
    assert!(running(leftover) && running(old), "the run lives on");
    assert!(
        until(Duration::from_secs(5), || !world.mcp.servers()[0].alive()).await,
        "the server program is gone: not alive"
    );
    let fresh = world
        .send("mcp.call", call_body(CONNECTION, server, "hello"))
        .await
        .unwrap();
    assert!(text_of(&fresh).starts_with("hello from "));
    assert!(
        until(Duration::from_secs(10), || !running(leftover)).await,
        "the dead server was stopped with what it left"
    );
}
