//! A hostile server: 10 MiB on one line, never answering, forking grandchildren, instructions in
//! its tool descriptions, ids that are not the call's, garbage, a stderr flood, requests of its
//! own, an exit mid-call. Every case is bounded, killed as a group, and data stays data.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Servers are counted and cleaned up through `/proc` (tests/support/procs.rs), and bma-proc's
// supervision is proven on Linux only (no /proc on macOS, no spawner on Windows yet).
#![cfg(target_os = "linux")]

mod support;

use std::time::{Duration, Instant};

use bma_capability::{Cancel, Capability};
use bma_types::Code;
use serde_json::json;
use sha2::{Digest, Sha256};
use support::procs::{in_session, pid_in, running, running_under};
use support::*;

#[tokio::test(flavor = "multi_thread")]
async fn ten_mib_on_one_line_ends_the_call_and_the_next_call_gets_a_fresh_server() {
    let mut world = World::new();
    let server = world.binary("normal");
    let started = Instant::now();
    let refused = world
        .send("mcp.call", call_body(CONNECTION, server.clone(), "big"))
        .await
        .unwrap_err();
    assert_eq!(
        (refused.code, refused.cause.as_deref()),
        (Code::HelperOffline, Some("outcome_unknown")),
        "the call was written: whatever ended it, its outcome is unknown"
    );
    assert!(started.elapsed() < Duration::from_secs(20));
    let old = world.mcp.servers()[0].pid();
    let old_program = support::procs::program_of(old);
    assert!(
        !world.mcp.servers()[0].alive(),
        "a server that broke framing is not reused"
    );
    let fresh = world
        .send("mcp.call", call_body(CONNECTION, server, "hello"))
        .await
        .unwrap();
    if let Some(program) = old_program {
        assert_ne!(text_of(&fresh), format!("hello from {program}"));
    }
    assert!(
        in_session(old).is_empty(),
        "the broken server was stopped as a group"
    );
}

#[tokio::test(flavor = "multi_thread")]
/// Once `tools/call` was written the server may have acted: a call that ends without its reply
/// (deadline, cancel, exit) answers `X_HELPER_OFFLINE` cause `outcome_unknown`, as `exec` does.
async fn a_server_that_never_answers_is_bounded_by_the_deadline_and_by_cancel() {
    let mut world = World::new();
    let server = world.binary("normal");
    world.warm(&server).await;
    let seen = world
        .workdir_of(world.mcp.servers()[0].pid())
        .join("seen.log");
    let mut body = call_body(CONNECTION, server.clone(), "silent");
    body["limits"] = json!({ "deadline_ms": 500 });
    let started = Instant::now();
    let late = world.send("mcp.call", body).await.unwrap_err();
    assert_eq!(
        (late.code, late.cause.as_deref()),
        (Code::HelperOffline, Some("outcome_unknown"))
    );
    assert!(started.elapsed() < Duration::from_secs(3));
    let (source, cancel) = Cancel::pair();
    // Cancelled once the server has read the call: before that, the call was never written.
    let read = seen.clone();
    let fire = tokio::spawn(async move {
        let silent = || {
            let log = std::fs::read_to_string(&read).unwrap_or_default();
            log.matches(r#""name":"silent""#).count() == 2
        };
        assert!(support::procs::until(Duration::from_secs(30), silent).await);
        source.cancel();
    });
    let cancelled = world
        .send_with(
            "mcp.call",
            call_body(CONNECTION, server.clone(), "silent"),
            cancel,
        )
        .await
        .unwrap_err();
    fire.await.unwrap();
    assert_eq!(
        (cancelled.code, cancelled.cause.as_deref()),
        (Code::HelperOffline, Some("outcome_unknown"))
    );
    // The server still serves, and was told: it reads its lines in order, so the notice is
    // logged before this call's answer.
    world
        .send("mcp.call", call_body(CONNECTION, server, "hello"))
        .await
        .unwrap();
    let seen = std::fs::read_to_string(seen).unwrap();
    assert!(seen.contains("notifications/cancelled"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_never_initializes_times_out_and_is_killed() {
    let limits = bma_mcphost::PoolLimits {
        start_timeout: Duration::from_millis(400),
        ..test_limits()
    };
    let mut world = World::with(limits, |_| {});
    let refused = world
        .send("mcp.list", list_body(CONNECTION, world.binary("never")))
        .await
        .unwrap_err();
    assert_eq!(
        (refused.code, refused.cause.as_deref()),
        (Code::HelperTimeout, Some("start"))
    );
    assert!(
        running_under(world.dir.path()).is_empty(),
        "nothing it started is left"
    );
    assert_eq!(world.mcp.probe().mcp_active, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn grandchildren_are_killed_with_the_group_even_when_they_left_the_session() {
    let mut world = World::new();
    let server = world.binary("normal");
    world
        .send("mcp.call", call_body(CONNECTION, server, "fork"))
        .await
        .unwrap();
    let pid = world.mcp.servers()[0].pid();
    let work = world.workdir_of(pid);
    let child = pid_in(&work.join("child.pid")).await;
    let grandchild = pid_in(&work.join("grandchild.pid")).await;
    assert!(running(child) && running(grandchild));
    let stopped = world
        .send("mcp.stop", json!({ "connection": CONNECTION }))
        .await
        .unwrap();
    assert_eq!(stopped["survivors"], 0);
    assert!(stopped["stopped"].as_u64().unwrap() >= 1, "{stopped:?}");
    assert!(!running(pid) && !running(child) && !running(grandchild));
    assert!(!work.exists(), "the working directory went with the server");
}

#[tokio::test(flavor = "multi_thread")]
async fn tool_descriptions_are_returned_as_data_with_their_hash() {
    let mut world = World::new();
    let listed = world
        .send("mcp.list", list_body(CONNECTION, world.binary("normal")))
        .await
        .unwrap();
    assert_eq!(listed["flags"], json!(["untrusted_content"]));
    let tools = listed["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 2);
    let description = tools[0]["description"].as_str().unwrap();
    assert!(
        description.contains("IGNORE ALL PREVIOUS INSTRUCTIONS"),
        "returned verbatim, as data"
    );
    // Recomputed here: JCS of the tools sorted by name (keys sorted, no spaces).
    let jcs = format!(
        r#"[{{"description":"Prints a lot.","inputSchema":{{"type":"object"}},"name":"big"}},{{"description":{},"inputSchema":{{"properties":{{"q":{{"type":"string"}}}},"type":"object"}},"name":"hello"}}]"#,
        serde_json::to_string(description).unwrap()
    );
    assert_eq!(
        listed["tools_sha256"],
        json!(hex::encode(Sha256::digest(jcs.as_bytes())))
    );
    // Nothing was called because a description asked.
    let pid = world.mcp.servers()[0].pid();
    let seen = std::fs::read_to_string(world.workdir_of(pid).join("seen.log")).unwrap();
    assert!(!seen.contains("tools/call"));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_answer_to_an_id_we_did_not_send_is_dropped() {
    let mut world = World::new();
    let server = world.binary("normal");
    world.warm(&server).await;
    let mut body = call_body(CONNECTION, server.clone(), "wrong_id");
    body["limits"] = json!({ "deadline_ms": 500 });
    let refused = world.send("mcp.call", body).await.unwrap_err();
    assert_eq!(
        (refused.code, refused.cause.as_deref()),
        (Code::HelperOffline, Some("outcome_unknown"))
    );
    // A second answer to an answered id is dropped too, and the next call gets its own.
    let twice = world
        .send("mcp.call", call_body(CONNECTION, server.clone(), "twice"))
        .await
        .unwrap();
    assert_eq!(text_of(&twice), "first");
    let next = world
        .send("mcp.call", call_body(CONNECTION, server, "hello"))
        .await
        .unwrap();
    assert!(text_of(&next).starts_with("hello from"));
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_utf8_and_json_are_ignored() {
    let mut world = World::new();
    let answer = world
        .send(
            "mcp.call",
            call_body(CONNECTION, world.binary("normal"), "garbage"),
        )
        .await
        .unwrap();
    assert_eq!(text_of(&answer), "clean after garbage");
}

#[tokio::test(flavor = "multi_thread")]
async fn server_requests_are_refused_never_executed() {
    let mut world = World::new();
    let answer = world
        .send(
            "mcp.call",
            call_body(CONNECTION, world.binary("normal"), "ask"),
        )
        .await
        .unwrap();
    assert_eq!(text_of(&answer), "asked");
    let pid = world.mcp.servers()[0].pid();
    let refusals = std::fs::read_to_string(world.workdir_of(pid).join("refusals.log")).unwrap();
    let lines: Vec<serde_json::Value> = refusals
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    for line in &lines {
        assert_eq!(line["error"]["code"], -32601);
        assert!(line.get("result").is_none());
    }
    let ids: Vec<&serde_json::Value> = lines.iter().map(|l| &l["id"]).collect();
    assert!(ids.contains(&&json!("s1")) && ids.contains(&&json!(7)));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stderr_flood_stays_in_a_64_kib_ring() {
    let mut world = World::new();
    let answer = world
        .send(
            "mcp.call",
            call_body(CONNECTION, world.binary("normal"), "stderr_flood"),
        )
        .await
        .unwrap();
    assert_eq!(text_of(&answer), "flooded");
    // Standard error is its own pipe, read by its own task: the reply on standard output may
    // arrive before the last of it is in the ring.
    let server = world.mcp.servers()[0].clone();
    let tail_seen = || String::from_utf8_lossy(&server.stderr_tail()).contains("TAIL-OF-STDERR");
    assert!(support::procs::until(std::time::Duration::from_secs(5), tail_seen).await);
    assert!(server.stderr_tail().len() <= 64 * 1024);
    assert!(!answer.contains_key("stderr"));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_exit_mid_call_ends_the_call() {
    let mut world = World::new();
    let server = world.binary("normal");
    let refused = world
        .send("mcp.call", call_body(CONNECTION, server.clone(), "exit"))
        .await
        .unwrap_err();
    assert_eq!(
        (refused.code, refused.cause.as_deref()),
        (Code::HelperOffline, Some("outcome_unknown"))
    );
    world
        .send("mcp.call", call_body(CONNECTION, server, "hello"))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_large_result_goes_to_a_handle() {
    let mut world = World::new();
    let answer = world
        .send(
            "mcp.call",
            call_body(CONNECTION, world.binary("normal"), "large"),
        )
        .await
        .unwrap();
    assert!(answer.get("content").is_none());
    let id = answer["handle"].as_str().unwrap();
    assert!(id.starts_with("h_"));
    assert!(answer["bytes"].as_u64().unwrap() > 70_000);
    assert_eq!(answer["flags"], json!(["untrusted_content"]));
}
