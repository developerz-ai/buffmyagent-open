//! A server whose program exits while a process it started keeps its stdout open: the call it was
//! serving ends then, not at its deadline, the server is stopped with what it left, and the next
//! call gets a new one.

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
    body["limits"] = json!({ "deadline_ms": 60_000 });
    let servers = world.scope.dirs.state.join("mcp/work");
    // The one server's working directory is found under the host's state while the call waits:
    // the program has exited by the time its pid file is whole.
    let left = async {
        let pid_file = || {
            let work = std::fs::read_dir(&servers).ok()?.flatten().next()?;
            Some(work.path().join("abandoned.pid"))
        };
        assert!(
            until(Duration::from_secs(10), || pid_file()
                .is_some_and(|file| file.exists()))
            .await
        );
        let leftover = pid_in(&pid_file().unwrap()).await;
        assert!(running(leftover), "it outlives the program");
        leftover
    };
    let asked = std::time::Instant::now();
    let (refused, leftover) = tokio::join!(world.send("mcp.call", body), left);
    let refused = refused.unwrap_err();
    assert!(
        asked.elapsed() < Duration::from_secs(20),
        "ended with the program, not at the deadline: {:?}",
        asked.elapsed()
    );
    assert_eq!(
        (refused.code, refused.cause.as_deref()),
        (Code::HelperOffline, Some("outcome_unknown"))
    );
    assert!(
        until(Duration::from_secs(10), || !running(leftover)).await,
        "the dead server was stopped with what it left"
    );
    let fresh = world
        .send("mcp.call", call_body(CONNECTION, server, "hello"))
        .await
        .unwrap();
    assert!(text_of(&fresh).starts_with("hello from "));
}
