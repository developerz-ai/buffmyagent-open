//! On a helper, evicting an item drains the executors' pools and stops a call still running with
//! it after the hard stop (spec 104/19.7), and `exec.cancel { org, actor | grant }` stops that
//! actor's or grant's work and nothing else (review round 2, R2-2).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use bma_capability::Cancel;
use bma_daemon::dispatch::handle;
use serde_json::{Value, json};
use support::exec::{CONNECTION, ITEM, sql_exec, sql_login, writers};
use support::{ORG_A, ORG_B, World, frame};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const GRANT: &str = "0192f0c0-5555-7000-8000-000000000005";

/// A database that takes the connection and never answers; `dialled` fires on its first bytes.
async fn silent_database() -> (u16, oneshot::Receiver<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (dialled, dialled_rx) = oneshot::channel();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0_u8; 64];
        let _ = socket.read(&mut buf).await;
        let _ = dialled.send(());
        while matches!(socket.read(&mut buf).await, Ok(n) if n > 0) {}
    });
    (port, dialled_rx)
}

/// An enrolment whose connection is local here, and an `exec` under grant [`GRANT`] in flight
/// against a database that never answers.
async fn in_flight() -> (Arc<bma_daemon::EnrolmentCtx>, JoinHandle<Value>, World) {
    let world = World::new();
    let material = world.seed("acme", ORG_A, Vec::new(), Some(&writers()));
    let vault = *bma_vault::hpke::Decapsulator::public_key(&material.keys().unwrap().vault);
    let ctx = world.open("acme");
    std::fs::write(
        ctx.dirs.enrolment.join("local.json"),
        format!(r#"{{"connections":["{CONNECTION}"]}}"#),
    )
    .unwrap();
    let (port, dialled) = silent_database().await;
    let item = sql_login(ORG_A, &vault, port, "app", "app", "not-a-real-password-019");
    let mut body = sql_exec(ORG_A, item, port, "SELECT 1", false);
    body["actor"]["grant"] = json!(GRANT);
    let task = tokio::spawn({
        let ctx = Arc::clone(&ctx);
        async move { handle(&ctx, frame("exec", body), Cancel::never()).await }
    });
    tokio::time::timeout(Duration::from_secs(10), dialled)
        .await
        .unwrap()
        .unwrap();
    (ctx, task, world)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secret_evict_stops_a_call_still_running_with_the_item_within_the_hard_stop() {
    let (ctx, task, _world) = in_flight().await;
    let started = Instant::now();
    let evicted = handle(
        &ctx,
        frame("secret.evict", json!({ "item_ids": [ITEM] })),
        Cancel::never(),
    )
    .await;
    assert_eq!(evicted["ok"], true, "{evicted}");
    let reply = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_millis(6500),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(reply["body"]["code"], "X_BROKER_DRAINING", "{reply}");
    assert_eq!(ctx.in_flight(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exec_cancel_stops_only_that_grants_work() {
    let (ctx, task, _world) = in_flight().await;
    let other = handle(
        &ctx,
        frame("exec.cancel", json!({ "org": ORG_A, "grant": ITEM })),
        Cancel::never(),
    )
    .await;
    assert_eq!(other["body"]["cancelled"], 0, "{other}");
    let foreign = handle(
        &ctx,
        frame("exec.cancel", json!({ "org": ORG_B, "grant": GRANT })),
        Cancel::never(),
    )
    .await;
    assert_eq!(foreign["code"], "X_BROKER_REQUEST_INVALID", "{foreign}");
    assert!(!task.is_finished(), "neither touched the call");
    let cancelled = handle(
        &ctx,
        frame("exec.cancel", json!({ "org": ORG_A, "grant": GRANT })),
        Cancel::never(),
    )
    .await;
    assert_eq!(cancelled["body"]["cancelled"], 1, "{cancelled}");
    let reply = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply["body"]["code"], "X_SECRET_NOT_GRANTED", "{reply}");
}
