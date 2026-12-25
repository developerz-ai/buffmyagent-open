//! A drain stops only what started before it (review round 2, R2-9): a call that resolved the
//! item after the drain began runs on, and the drain does not wait for it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod batch_support;
mod exec_support;
mod pool_support;

use std::str::FromStr;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use batch_support::network;
use bma_broker::pool::DrainScope;
use bma_exec::work::Cancel;
use bma_types::{Code, OrgId};
use bma_vault::Injection;
use exec_support::{ORG, bytes, executor, http_request, item_id, sealed_value, with_secret};
use serde_json::json;

const LATER: &str = "0192f0c0-6666-7000-8000-00000000000c";

fn secret_call() -> serde_json::Value {
    let item = item_id(1);
    let sealed = sealed_value(
        item,
        b"canary-drain-epoch-0001",
        &["api.example.com"],
        Injection::Bearer,
    );
    with_secret(
        http_request("https://api.example.com/v1/me", &[]),
        item,
        vec![sealed],
    )
}

/// Polls `drain` once: its first poll marks what is running before it answers pending, so a
/// call started after this is after the mark, whatever the scheduler does.
async fn mark<F: Future>(drain: &mut std::pin::Pin<Box<F>>) {
    let pending = std::future::poll_fn(|cx| Poll::Ready(drain.as_mut().poll(cx).is_pending()));
    assert!(
        pending.await,
        "the drain is waiting for the call from before"
    );
}

async fn until(ready: impl Fn() -> bool) {
    let waited = async {
        while !ready() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(60), waited)
        .await
        .expect("the event never happened");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drain_stops_only_calls_started_before_it() {
    let (broker, server) = network(Duration::from_secs(60)).await;
    let exec = Arc::new(executor(broker, "replica-a"));
    let before = {
        let exec = exec.clone();
        tokio::spawn(async move { exec.run_json(&bytes(&secret_call())).await })
    };
    until(|| server.requests() == 1).await;
    let scope = DrainScope {
        org: Some(OrgId::from_str(ORG).unwrap()),
        connection: None,
        items: vec![item_id(1)],
    };
    let started = Instant::now();
    let mut drain = Box::pin(exec.drain(&scope));
    mark(&mut drain).await;
    let mut later_call = secret_call();
    later_call["actor"]["grant"] = json!(LATER);
    let after = {
        let exec = exec.clone();
        tokio::spawn(async move { exec.run_json(&bytes(&later_call)).await })
    };
    until(|| server.requests() == 2).await;
    let report = drain.await;
    // The hard stop, with slack for a slow runner: far short of the later call's 60 s answer.
    assert!(
        started.elapsed() < bma_exec::pools::HARD_STOP + Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(report.stopped, 1, "only the call from before the drain");
    let stopped = before.await.unwrap();
    assert_eq!(stopped.code, Some(Code::BrokerDraining), "{stopped:?}");
    assert!(!after.is_finished(), "the later call runs on");
    let cancel = Cancel {
        org: OrgId::from_str(ORG).unwrap(),
        actor: None,
        grant: Some(LATER.into()),
        membership: None,
    };
    assert_eq!(exec.cancel(&cancel).unwrap(), 1);
    assert_eq!(after.await.unwrap().code, Some(Code::SecretNotGranted));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drain_does_not_wait_for_calls_started_after_it() {
    // Every answer takes 2 s: the call from before ends on its own, well inside the hard stop.
    let (broker, server) = network(Duration::from_secs(2)).await;
    let exec = Arc::new(executor(broker, "replica-a"));
    let before = {
        let exec = exec.clone();
        tokio::spawn(async move { exec.run_json(&bytes(&secret_call())).await })
    };
    until(|| server.requests() == 1).await;
    let scope = DrainScope {
        org: Some(OrgId::from_str(ORG).unwrap()),
        connection: None,
        items: vec![item_id(1)],
    };
    let mut drain = Box::pin(exec.drain(&scope));
    mark(&mut drain).await;
    // Spaces the two calls' ends by 800 ms; the mark itself is already taken.
    tokio::time::sleep(Duration::from_millis(800)).await;
    let after = {
        let exec = exec.clone();
        tokio::spawn(async move { exec.run_json(&bytes(&secret_call())).await })
    };
    until(|| server.requests() == 2).await;
    let report = drain.await;
    assert_eq!(report.stopped, 0, "the call from before ended on its own");
    assert!(
        !after.is_finished(),
        "the drain returned when the call from before ended, not when the later one did"
    );
    assert!(before.await.unwrap().code.is_none());
    assert!(
        after.await.unwrap().code.is_none(),
        "the later call was never stopped"
    );
}
