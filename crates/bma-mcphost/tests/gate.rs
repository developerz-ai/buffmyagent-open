//! The gate of `mcp.call`: a canonical `MCP` request with the tool name passes the executor's
//! `GateCheck` before the server is started or written to. A refused gate writes nothing.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Servers are counted and cleaned up through `/proc` (tests/support/procs.rs), and bma-proc's
// supervision is proven on Linux only (no /proc on macOS, no spawner on Windows yet).
#![cfg(target_os = "linux")]

mod support;

use std::sync::atomic::Ordering;

use bma_capability::{Cancel, Capability, Ctx};
use bma_exec::message::TokenKind;
use bma_types::Code;
use serde_json::json;
use support::procs::running_under;
use support::*;

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_gate_starts_and_writes_nothing() {
    let mut world = World::new();
    world.gate.refuse.store(true, Ordering::SeqCst);
    let refused = world
        .send(
            "mcp.call",
            call_body(CONNECTION, world.binary("normal"), "hello"),
        )
        .await
        .unwrap_err();
    assert_eq!(refused.code, Code::HelperApprovalRefused);
    assert!(world.mcp.servers().is_empty());
    assert!(running_under(world.dir.path()).is_empty());
    let urls = world.gate.urls.lock().unwrap().clone();
    let spec = serde_json::from_value(world.binary("normal")).unwrap();
    let digest = bma_mcphost::digest::server_digest(&spec).unwrap();
    assert_eq!(
        urls,
        [format!(
            "mcp+https://stdio-{CONNECTION}.invalid/{digest}#hello"
        )]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_passed_gate_lets_the_call_through_once() {
    let mut world = World::new();
    world
        .send("mcp.list", list_body(CONNECTION, world.binary("normal")))
        .await
        .unwrap();
    assert_eq!(
        world.gate.seen.load(Ordering::SeqCst),
        0,
        "a list is not a call"
    );
    world
        .send(
            "mcp.call",
            call_body(CONNECTION, world.binary("normal"), "hello"),
        )
        .await
        .unwrap();
    assert_eq!(world.gate.seen.load(Ordering::SeqCst), 1);
    let pid = world.mcp.servers()[0].pid();
    let seen = std::fs::read_to_string(world.workdir_of(pid).join("seen.log")).unwrap();
    assert_eq!(seen.matches("tools/call").count(), 1);
}

/// The gate and the server read the same arguments, and those are the ones that were written.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_is_sent_the_arguments_as_they_were_written() {
    let mut world = World::new();
    let written = concat!(
        r#"{"a":[{"$serde_json::private::Number":"1"},"#,
        r#"{"$serde_json::private::RawValue":"{\"c\":1}"}],"#,
        r#""q":{"$serde_json::private::RawValue":"\"x\""}}"#
    );
    let mut call = call_body(CONNECTION, world.binary("normal"), "hello");
    call["arguments"] = json!({});
    // The whole message is read from text, as a frame of the tunnel is.
    let text = call
        .to_string()
        .replace("\"arguments\":{}", &format!("\"arguments\":{written}"));
    let call = serde_json::from_str(&text).unwrap();
    world.send("mcp.call", call).await.unwrap();
    let pid = world.mcp.servers()[0].pid();
    let seen = std::fs::read_to_string(world.workdir_of(pid).join("seen.log")).unwrap();
    let line = seen.lines().find(|line| line.contains("tools/call"));
    let member = |text: &str, name: &str| {
        let members = bma_broker::json_walk::members(text).unwrap();
        let found = members.iter().find(|(key, _)| key == name).unwrap();
        found.1.to_owned()
    };
    let sent = member(&member(line.unwrap(), "params"), "arguments");
    let digest = |text: &str| {
        bma_canon::mcp_body_sha256_of_text(text)
            .unwrap()
            .to_string()
    };
    assert_eq!(*world.gate.arguments.lock().unwrap(), [digest(&sent)]);
    assert_eq!(sent, written);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bad_call_is_refused_before_the_gate() {
    let mut world = World::new();
    let server = world.binary("normal");
    let mut expired = call_body(CONNECTION, server.clone(), "hello");
    expired["exp"] = json!(NOW);
    let mut actor = call_body(CONNECTION, server.clone(), "hello");
    actor["actor"]["person"] = json!("not-a-uuid");
    let mut nonce = call_body(CONNECTION, server.clone(), "hello");
    nonce["nonce"] = json!("short");
    let cases = [
        (expired, Code::BrokerRequestExpired),
        // Whose call it is is decided first (`crate::owner`): a person who is not the owner.
        (actor, Code::SecretNotGranted),
        (nonce, Code::BrokerRequestInvalid),
        (
            call_body(CONNECTION, server.clone(), "a b"),
            Code::CanonicalInvalid,
        ),
        (
            call_body(CONNECTION, server.clone(), "../x"),
            Code::CanonicalInvalid,
        ),
    ];
    for (body, code) in cases {
        assert_eq!(world.send("mcp.call", body).await.unwrap_err().code, code);
    }
    assert_eq!(world.gate.seen.load(Ordering::SeqCst), 0);
    assert!(world.mcp.servers().is_empty());
}

/// An agent token need not belong to an agent definition: the call is its person's, and the gate
/// still reads that an agent asks.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_token_that_names_no_agent_calls_as_its_person() {
    let mut world = World::new();
    let mut body = call_body(CONNECTION, world.binary("normal"), "hello");
    body["actor"]["token_kind"] = json!("agent");
    world.send("mcp.call", body).await.unwrap();
    assert_eq!(
        *world.gate.actors.lock().unwrap(),
        [(format!("user:{PERSON}"), TokenKind::Agent)]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_approved_call_runs_once() {
    let mut world = World::new();
    let mut body = call_body(CONNECTION, world.binary("normal"), "hello");
    body["approval"] = json!({ "kind": "test" });
    world.send("mcp.call", body.clone()).await.unwrap();
    // Its id (`mcp:<nonce>`) is taken before the gate, so the replay never reaches the gate or
    // the approval store (which also spent the nonce).
    let replay = world.send("mcp.call", body).await.unwrap_err();
    assert_eq!(replay.code, Code::BrokerRequestReplayed);
    assert_eq!(world.gate.seen.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_body_with_an_unknown_field_is_refused_without_echo() {
    let mut world = World::new();
    let mut body = call_body(CONNECTION, world.binary("normal"), "hello");
    body["shell"] = json!("rm -rf / # secret-looking-text");
    let refused = world.send("mcp.call", body).await.unwrap_err();
    assert_eq!(
        (refused.code, refused.cause.as_deref()),
        (Code::BrokerRequestInvalid, Some("shape"))
    );
    assert!(!format!("{refused:?}").contains("secret-looking-text"));
    let mut sandboxed = world.binary("normal");
    sandboxed["sandbox"] = json!("strict");
    let refused = world
        .send("mcp.list", list_body(CONNECTION, sandboxed))
        .await
        .unwrap_err();
    assert_eq!(refused.code, Code::HelperSandboxUnavailable);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unconfigured_host_answers_unsupported_and_the_types_are_registered() {
    let world = World::new();
    let bare = bma_mcphost::McpHost::new(&world.scope, None);
    let ctx = Ctx {
        scope: &world.scope,
        cancel: Cancel::never(),
    };
    let body = resolve_body("npx", "x", Some("1.0.0"));
    let refused = bare
        .handle(&ctx, "mcp.resolve", body.as_object().unwrap().clone())
        .await
        .unwrap_err();
    assert_eq!(refused.code, Code::HelperUnsupported);
    let registration = bma_capability::registered()
        .into_iter()
        .find(|r| r.name == "bma-mcphost")
        .unwrap();
    assert_eq!(
        registration.types,
        ["mcp.resolve", "mcp.list", "mcp.call", "mcp.stop"]
    );
    assert_eq!(bma_mcphost::CAPABILITY, "bma-mcphost");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_call_sent_twice_runs_once() {
    let mut world = World::new();
    let body = call_body(CONNECTION, world.binary("normal"), "hello");
    world.send("mcp.call", body.clone()).await.unwrap();
    let replayed = world.send("mcp.call", body).await.unwrap_err();
    assert_eq!(replayed.code, Code::BrokerRequestReplayed);
    assert_eq!(world.gate.seen.load(Ordering::SeqCst), 1, "gated once");
    let pid = world.mcp.servers()[0].pid();
    let seen = std::fs::read_to_string(world.workdir_of(pid).join("seen.log")).unwrap();
    assert_eq!(seen.matches("tools/call").count(), 1, "written once");
}
