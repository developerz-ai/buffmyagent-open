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
