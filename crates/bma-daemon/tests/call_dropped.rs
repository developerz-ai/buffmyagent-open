//! A stdio `mcp.call` whose capability does not answer within the cancel grace may have reached
//! its server: it answers `X_HELPER_OFFLINE`, cause `outcome_unknown`, never a refusal that reads
//! as "not run" (`105/14`, review round 3).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use bma_capability::{BoxFuture, Cancel, Capability, Ctx, Host, Json, Refusal};
use bma_daemon::dispatch::handle;
use serde_json::json;
use support::{ORG_A, World, frame};

/// Never answers, cancel or not: a server that took the call and went quiet.
struct Deaf;

impl Capability for Deaf {
    fn handle<'a>(
        &'a self,
        _ctx: &'a Ctx<'a>,
        _t: &'a str,
        _body: Json,
    ) -> BoxFuture<'a, Result<Json, Refusal>> {
        Box::pin(std::future::pending())
    }
}

mod deaf {
    bma_capability::register!("test-deaf", ["mcp.call"], |_scope| Ok(std::sync::Arc::new(
        super::Deaf
    )));
}

#[tokio::test]
async fn a_dropped_call_is_an_unknown_outcome_paused_or_not() {
    let world = World::new();
    world.seed("acme", ORG_A, Vec::new(), None);
    let ctx = world.open("acme");
    for pause in [false, true] {
        let (source, cancel) = Cancel::pair();
        let task = tokio::spawn({
            let ctx = Arc::clone(&ctx);
            async move { handle(&ctx, frame("mcp.call", json!({})), cancel).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        if pause {
            ctx.set_paused(Some("kill".into())).unwrap();
        }
        source.cancel();
        let reply = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply["code"], "X_HELPER_OFFLINE", "{reply}");
        assert_eq!(reply["cause"], "outcome_unknown", "{reply}");
        ctx.set_paused(None).unwrap();
    }
}
