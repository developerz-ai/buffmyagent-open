//! A request the helper stops: an `exec` in flight is dropped on a tunnel cancel or a stop, its
//! upstream sees the connection close, and the answer comes back at once. A shutting-down
//! enrolment admits nothing.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use bma_capability::{Cancel, Host, KillScope, Shutdown};
use bma_daemon::dispatch::handle;
use serde_json::json;
use support::exec::{CONNECTION, sql_exec, sql_login, writers};
use support::{ORG_A, World, frame};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

/// A database that reads the client's first bytes, never answers, and reports when the client
/// closes the connection.
async fn silent_database() -> (u16, oneshot::Receiver<()>, oneshot::Receiver<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (dialled, dialled_rx) = oneshot::channel();
    let (closed, closed_rx) = oneshot::channel();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0_u8; 64];
        let _ = socket.read(&mut buf).await;
        let _ = dialled.send(());
        loop {
            match socket.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        let _ = closed.send(());
    });
    (port, dialled_rx, closed_rx)
}

/// An exec dialled and held, then `arm` (untimed), then `stop`: the exec must answer within 2 s
/// of the stop alone. Answers what `arm` answered.
async fn stopped_exec<T>(
    arm: impl AsyncFnOnce(&Arc<bma_daemon::EnrolmentCtx>) -> T,
    stop: impl FnOnce(&Arc<bma_daemon::EnrolmentCtx>, bma_capability::CancelSource),
) -> T {
    let world = World::new();
    let material = world.seed("acme", ORG_A, Vec::new(), Some(&writers()));
    let vault = *bma_vault::hpke::Decapsulator::public_key(&material.keys().unwrap().vault);
    let ctx = world.open("acme");
    // The person's mark, sealed with the enrolment's key through the daemon's trust files.
    let id = CONNECTION.parse().unwrap();
    bma_egress::local::add(&ctx.dirs.enrolment, id, &["127.0.0.1".to_owned()]).unwrap();
    let (port, dialled, closed) = silent_database().await;
    let item = sql_login(ORG_A, &vault, port, "app", "app", "not-a-real-password-009");
    let (source, cancel) = Cancel::pair();
    let task = tokio::spawn({
        let ctx = Arc::clone(&ctx);
        async move {
            handle(
                &ctx,
                frame("exec", sql_exec(ORG_A, item, port, "SELECT 1", false)),
                cancel,
            )
            .await
        }
    });
    tokio::time::timeout(Duration::from_secs(10), dialled)
        .await
        .unwrap()
        .unwrap();
    let armed = arm(&ctx).await;
    let started = Instant::now();
    stop(&ctx, source);
    let reply = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(reply["ok"], false, "{reply}");
    assert_eq!(reply["code"], "X_HELPER_OFFLINE");
    // Dialled already: the caller is never told it did not happen.
    assert_eq!(
        reply["cause"],
        bma_daemon::dispatch::OUTCOME_UNKNOWN,
        "{reply}"
    );
    tokio::time::timeout(Duration::from_secs(2), closed)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ctx.in_flight(), 0);
    armed
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tunnel_cancel_drops_the_exec_and_its_connection() {
    stopped_exec(async |_| {}, |_, source| source.cancel()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_drops_the_exec_and_its_connection() {
    stopped_exec(
        async |_| {},
        |ctx, source| {
            let ctx = Arc::clone(ctx);
            tokio::spawn(async move {
                let _keep = source;
                let _ = ctx
                    .stop(&Shutdown::Kill(bma_capability::KillScope::All))
                    .await;
            });
        },
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_project_kill_drops_that_projects_exec_only_and_counts_it() {
    type Rows = Vec<(&'static str, bma_capability::Stopped)>;
    // Our kill answers after the exec was dropped: its rows are waited for, not assumed to be
    // there when the exec's own answer arrives. The other project's kill runs first, untimed.
    let (record, rows) = oneshot::channel::<Rows>();
    let other = stopped_exec(
        async |ctx| {
            let other = KillScope::Project("0192f0c0-2222-7000-8000-0000000000ff".into());
            let other = ctx.stop(&Shutdown::Kill(other)).await;
            // The other project's kill left this exec running.
            assert_eq!(ctx.in_flight(), 1);
            other
        },
        move |ctx, source| {
            let ctx = Arc::clone(ctx);
            tokio::spawn(async move {
                let _keep = source;
                let ours = KillScope::Project(support::exec::PROJECT.into());
                let _ = record.send(ctx.stop(&Shutdown::Kill(ours)).await);
            });
        },
    )
    .await;
    let ours = tokio::time::timeout(Duration::from_secs(30), rows)
        .await
        .expect("our kill answered")
        .expect("the kill ran to its end");
    let requests = |rows: &Rows| {
        rows.iter()
            .find(|(name, _)| *name == "requests")
            .map(|r| r.1)
    };
    assert_eq!(
        requests(&other).map(|r| (r.stopped, r.survivors)),
        Some((0, 0))
    );
    assert_eq!(
        requests(&ours).map(|r| (r.stopped, r.survivors)),
        Some((1, 0))
    );
}

#[tokio::test]
async fn a_stopping_enrolment_admits_nothing() {
    let world = World::new();
    world.seed("acme", ORG_A, Vec::new(), None);
    let ctx = world.open("acme");
    ctx.begin_stopping();
    let reply = handle(&ctx, frame("ping", json!({})), Cancel::never()).await;
    assert_eq!(reply["code"], "X_HELPER_OFFLINE");
    assert_eq!(ctx.in_flight(), 0);
}

#[test]
fn only_exec_is_dropped_on_a_cancel_and_oauth_runs_to_its_end() {
    assert!(bma_daemon::dispatch::drops_on_cancel("exec"));
    for t in ["oauth.exchange", "oauth.refresh", "oauth.forget", "ping"] {
        assert!(!bma_daemon::dispatch::drops_on_cancel(t), "{t}");
    }
}
