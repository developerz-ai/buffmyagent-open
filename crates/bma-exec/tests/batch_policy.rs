//! `exec.batch` after review round 1: `stop_on_error` stops on a failure only (C2), a single
//! `exec` with `tainted_input` carries the flag (C8), and a `resolved` `mcp_http` step answers
//! its facts (M1).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod batch_support;
mod exec_support;
mod pool_support;

use std::time::Duration;

use batch_support::{batch, call, named, ok, run, step, world};
use bma_exec::{ExecFlag, Outcome, Status};
use exec_support::bytes;
use serde_json::json;

#[tokio::test]
async fn a_step_that_needs_a_decision_does_not_stop_the_batch() {
    let (exec, _server) = world(Duration::from_millis(300)).await;
    let mut decided = step("a", &[], call("/v1/a"));
    decided["policy"] = json!("resolved");
    let mut stopping = batch(vec![
        decided,
        step("slow", &[], call("/v1/slow")),
        step("b", &["slow"], call("/v1/b")),
    ]);
    stopping["stop_on_error"] = json!(true);
    let result = run(&exec, &stopping).await;
    assert_eq!(named(&result, "a").outcome, Outcome::NeedsDecision);
    assert!(ok(named(&result, "slow")));
    let b = named(&result, "b");
    assert!(ok(b), "nothing failed, so nothing stops: {b:?}");
}

#[tokio::test]
async fn a_single_exec_with_tainted_input_carries_the_flag() {
    let (exec, _server) = world(Duration::ZERO).await;
    let mut tainted = call("/v1/me");
    tainted["tainted_input"] = json!(true);
    let result = exec.run_json(&bytes(&tainted)).await;
    assert_eq!(result.status, Status::Ok, "{result:?}");
    assert!(result.flags.contains(&ExecFlag::TaintedInput));
    let plain = exec.run_json(&bytes(&call("/v1/me"))).await;
    assert!(!plain.flags.contains(&ExecFlag::TaintedInput));
}

#[tokio::test]
async fn a_resolved_mcp_http_step_answers_its_facts_and_sends_nothing() {
    use base64::Engine;
    let (exec, server) = world(Duration::ZERO).await;
    let mut single = call("/mcp");
    single["connection"]["kind"] = json!("mcp_http");
    let rpc = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}"#;
    single["request"] = json!({
        "method": "POST",
        "url": "https://api.example.com/mcp",
        "headers": [["content-type", "application/json"], ["x-dropped", "1"]],
        "body_b64": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(rpc),
    });
    let mut resolved = step("a", &[], single.clone());
    resolved["policy"] = json!("resolved");
    let result = run(&exec, &batch(vec![resolved])).await;
    let a = named(&result, "a");
    assert_eq!(a.outcome, Outcome::NeedsDecision, "{a:?}");
    let decision = a.decision.as_ref().unwrap();
    assert_eq!(decision.method.as_deref(), Some("POST"));
    assert_eq!(decision.host, "api.example.com");
    assert_eq!(decision.path.as_deref(), Some("/mcp"));
    assert_eq!(server.requests(), 0, "nothing was sent");
    // The app decides and sends the step alone: the hash an approval binds is the same.
    let alone = exec.run_json(&bytes(&single)).await;
    assert_eq!(alone.status, Status::Ok, "{alone:?}");
    assert_eq!(
        alone.request_hash.as_deref(),
        Some(decision.request_hash.as_str())
    );
}
