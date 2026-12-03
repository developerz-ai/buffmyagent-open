//! Dispatch on one enrolment: version floor, pause, 64 in flight, unknown and unbuilt types.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use bma_capability::{BoxFuture, Cancel, Capability, Ctx, Host, Json, Refusal, Shutdown};
use bma_daemon::dispatch::handle;
use serde_json::{Value, json};
use support::{ORG_A, World, frame};

/// Holds every request until its cancel fires, then answers `{ cancelled: true }`.
struct Hold;

impl Capability for Hold {
    fn handle<'a>(
        &'a self,
        ctx: &'a Ctx<'a>,
        _t: &'a str,
        _body: Json,
    ) -> BoxFuture<'a, Result<Json, Refusal>> {
        let mut cancel = ctx.cancel.clone();
        Box::pin(async move {
            cancel.cancelled().await;
            let mut out = Json::new();
            out.insert("cancelled".into(), Value::Bool(true));
            Ok(out)
        })
    }
}

mod hold {
    bma_capability::register!("test-hold", ["run.start"], |_scope| Ok(
        std::sync::Arc::new(super::Hold)
    ));
}

fn code(reply: &Value) -> Option<&str> {
    reply["code"].as_str()
}

#[tokio::test]
async fn ping_answers_and_unknown_or_unbuilt_types_are_unsupported() {
    let world = World::new();
    world.seed("acme", ORG_A, Vec::new(), None);
    let ctx = world.open("acme");
    let ping = handle(&ctx, frame("ping", json!({})), Cancel::never()).await;
    assert_eq!(ping["ok"], true);
    assert!(ping["body"]["now"].as_u64().unwrap() > 0);
    for t in ["frobnicate", "exec.batch", "watch.set", "hello"] {
        let reply = handle(&ctx, frame(t, json!({})), Cancel::never()).await;
        assert_eq!(code(&reply), Some("X_HELPER_UNSUPPORTED"), "{t}");
    }
    let foreign = handle(
        &ctx,
        json!({ "p": "other", "v": 1, "t": "ping" }),
        Cancel::never(),
    )
    .await;
    assert_eq!(code(&foreign), Some("X_HELPER_UNSUPPORTED"));
}

#[tokio::test]
async fn paused_answers_only_the_listed_types() {
    let world = World::new();
    world.seed("acme", ORG_A, Vec::new(), None);
    let ctx = world.open("acme");
    ctx.set_paused(Some("pause-1".into())).unwrap();
    let exec = handle(&ctx, frame("exec", json!({})), Cancel::never()).await;
    assert_eq!(code(&exec), Some("X_HELPER_PAUSED"));
    let ping = handle(&ctx, frame("ping", json!({})), Cancel::never()).await;
    assert_eq!(ping["ok"], true);
    // The pause survives a restart of the enrolment.
    drop(ctx);
    let again = world.open("acme");
    assert_eq!(again.paused().as_deref(), Some("pause-1"));
    again.set_paused(None).unwrap();
    let exec = handle(
        &again,
        frame("secret.evict", json!({ "item_ids": [] })),
        Cancel::never(),
    )
    .await;
    assert_eq!(exec["ok"], true);
}

#[tokio::test]
async fn below_the_version_floor_only_ping_answers() {
    let world = World::new();
    world.seed("acme", ORG_A, Vec::new(), None);
    let ctx = world.open("acme");
    let result = json!({ "p": "bma.helper", "v": 1, "t": "hello.result", "body": {
        "proto": 1, "min_helper_version": "99.0.0", "server_time": 1, "evict": [], "messages": []
    }});
    bma_daemon::hello::on_frame(&ctx, result).await;
    let exec = handle(&ctx, frame("exec", json!({})), Cancel::never()).await;
    assert_eq!(code(&exec), Some("X_HELPER_UPDATE_REQUIRED"));
    assert_eq!(
        handle(&ctx, frame("ping", json!({})), Cancel::never()).await["ok"],
        true
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sixty_fifth_request_in_flight_is_busy_and_a_stop_releases_them() {
    let world = World::new();
    world.seed("acme", ORG_A, Vec::new(), None);
    let ctx = world.open("acme");
    let mut held = Vec::new();
    for _ in 0..64 {
        let ctx = Arc::clone(&ctx);
        held.push(tokio::spawn(async move {
            handle(&ctx, frame("run.start", json!({})), Cancel::never()).await
        }));
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        while ctx.in_flight() < 64 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let busy = handle(&ctx, frame("ping", json!({})), Cancel::never()).await;
    assert_eq!(code(&busy), Some("X_HELPER_BUSY"));
    let _ = ctx.stop(&Shutdown::Exit).await;
    for task in held {
        let reply = task.await.unwrap();
        assert_eq!(reply["body"]["cancelled"], true);
    }
    assert_eq!(ctx.in_flight(), 0);
    assert_eq!(
        handle(&ctx, frame("ping", json!({})), Cancel::never()).await["ok"],
        true
    );
}

#[tokio::test]
async fn a_request_cancel_reaches_the_capability() {
    let world = World::new();
    world.seed("acme", ORG_A, Vec::new(), None);
    let ctx = world.open("acme");
    let (source, cancel) = Cancel::pair();
    let task = tokio::spawn({
        let ctx = Arc::clone(&ctx);
        async move { handle(&ctx, frame("run.start", json!({})), cancel).await }
    });
    tokio::task::yield_now().await;
    source.cancel();
    let reply = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply["body"]["cancelled"], true);
}
