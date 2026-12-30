//! `meta.sent` and the status of a refused `mcp_http` call are the call's own: a token refreshed
//! for it is another request, to another server, and neither makes the call look sent nor lends it
//! a status.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod mcp_support;
mod oauth_provider;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use bma_broker::Refusal;
use bma_exec::{ExecResult, GateCheck, GateInput, GateOutcome};
use bma_types::Code;
use mcp_support::run;
use oauth_provider::{Provider, World, call, echo};
use serde_json::Value;
use support::{Recorded, reply};

/// A gate that has no proof for any call.
struct Refusing;

impl GateCheck for Refusing {
    fn check(&self, _: &GateInput<'_>) -> Result<GateOutcome, Refusal> {
        Err(Refusal::from(Code::HelperApprovalRefused).with_cause("missing"))
    }
}

fn sent(result: &ExecResult) -> Value {
    serde_json::to_value(result).unwrap()["meta"]["sent"].clone()
}

async fn ask(world: &World) -> ExecResult {
    let exchanged = world.exchange().await;
    run(
        &world.exec,
        &call(exchanged["secret_ref"].as_str().unwrap()),
    )
    .await
}

#[tokio::test]
async fn a_call_refused_after_its_token_was_refreshed_was_not_sent() {
    // The token is about to expire, so it is refreshed before the gate is asked.
    let world = World::with_gate(Provider::new(30, true), echo(), Arc::new(Refusing)).await;
    let result = ask(&world).await;
    assert_eq!(world.provider.refreshes.load(Ordering::SeqCst), 1);
    assert_eq!(result.code, Some(Code::HelperApprovalRefused), "{result:?}");
    assert_eq!(sent(&result), false, "{result:?}");
    assert!(result.http.is_none(), "{result:?}");
    assert!(world.mcp.requests().is_empty());
}

#[tokio::test]
async fn a_refresh_that_fails_after_a_401_leaves_the_calls_own_status() {
    let unauthorized: support::Handler = Arc::new(|_: &Recorded| reply(401, &[], b""));
    let provider = Provider::new(3600, true);
    let world = World::new(provider.clone(), unauthorized).await;
    let exchanged = world.exchange().await;
    // The provider answers the refresh with `400 invalid_grant`.
    *provider.valid.lock().unwrap() = None;
    let request = call(exchanged["secret_ref"].as_str().unwrap());
    let result = run(&world.exec, &request).await;
    assert_eq!(result.code, Some(Code::SecretRevoked), "{result:?}");
    assert_eq!(sent(&result), true, "{result:?}");
    let status = result.http.as_ref().map(|head| head.status);
    assert_eq!(status, Some(401), "{result:?}");
}
