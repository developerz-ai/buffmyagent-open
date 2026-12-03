//! Approved calls and the retry their refusal offers: an open breaker refuses before the
//! approval is spent, so the retry under the same id and approval goes out; a full pool after
//! the approval was spent keeps the id, offers no retry, and a batch does not record the step
//! `not_sent`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod admission_support;
mod exec_support;
mod pool_support;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use admission_support::{Ledger, run};
use bma_broker::pool::{Bounds, ManualClock, Site};
use bma_exec::pools::PoolsConfig;
use bma_types::Code;
use exec_support::{bytes, executor, http_request};
use support::{BOUND_IP, Net, Pki, broker};

/// `message` carrying an approval proof: its nonce is spent once the call goes ahead.
fn approved(mut message: serde_json::Value) -> Vec<u8> {
    message["approval"] = serde_json::json!({ "proof": "made-up" });
    bytes(&message)
}

#[tokio::test]
async fn an_approved_call_that_meets_an_open_breaker_keeps_its_approval_for_the_retry() {
    let pki = Pki::new();
    let server = pool_support::keep_alive(
        pki.server(&["api.example.com"], &[b"http/1.1"]),
        Duration::ZERO,
    )
    .await;
    server.status.store(503, Ordering::SeqCst);
    let net = Arc::new(Net::default());
    net.answer("api.example.com", &[&[BOUND_IP]])
        .route(BOUND_IP, server.addr);
    let clock = Arc::new(ManualClock::default());
    let mut config = PoolsConfig::new(Site::Sidecar);
    config.clock = clock.clone();
    let ledger = Arc::new(Ledger::default());
    let exec = executor(broker(&net, &pki), "replica-a")
        .with_pools(config)
        .with_admission(ledger.clone());
    let url = "https://api.example.com/v1";
    for _ in 0..5 {
        let failing = bytes(&http_request(url, &["api.example.com"]));
        assert_eq!(run(&exec, &failing).await.code, None);
    }
    let message = approved(http_request(url, &["api.example.com"]));
    let open = run(&exec, &message).await;
    assert!(open.meta.breaker, "{open:?}");
    assert!(open.meta.retry_after_ms.is_some());
    // The breaker closes; the retry under the same id and approval goes out.
    server.status.store(200, Ordering::SeqCst);
    clock.advance(Duration::from_secs(34));
    let retried = run(&exec, &message).await;
    assert_eq!(
        retried.code, None,
        "the approval was not spent: {retried:?}"
    );
    assert_eq!(retried.http.as_ref().unwrap().status, 200);
    assert_eq!(server.requests(), 6);
}

#[tokio::test]
async fn an_approved_call_that_finds_the_pool_full_keeps_its_id_and_offers_no_retry() {
    let pki = Pki::new();
    let slow = pool_support::keep_alive(
        pki.server(&["api.example.com"], &[b"http/1.1"]),
        Duration::from_secs(30),
    )
    .await;
    let net = Arc::new(Net::default());
    net.answer("api.example.com", &[&[BOUND_IP]])
        .route(BOUND_IP, slow.addr);
    let mut config = PoolsConfig::new(Site::Sidecar);
    config.http = Bounds {
        max_per_key: 1,
        ..Bounds::http(Site::Sidecar).with_acquire_wait(Duration::from_millis(200))
    };
    let ledger = Arc::new(Ledger::default());
    let exec = Arc::new(
        executor(broker(&net, &pki), "replica-a")
            .with_pools(config)
            .with_admission(ledger.clone()),
    );
    let url = "https://api.example.com/v1";
    let holder = {
        let exec = exec.clone();
        let message = bytes(&http_request(url, &["api.example.com"]));
        tokio::spawn(async move { run(&exec, &message).await })
    };
    let held = async {
        while slow.requests() == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(60), held)
        .await
        .expect("the holding call never reached the server");
    // The approval is spent, then the pool is full: the call can never run again under this id.
    let message = approved(http_request(url, &["api.example.com"]));
    let full = run(&exec, &message).await;
    assert_eq!(full.code, Some(Code::HostTimeout), "{full:?}");
    assert!(!full.meta.pool, "no retry is offered: {full:?}");
    assert_eq!(full.meta.retry_after_ms, None, "{full:?}");
    assert!(ledger.released.lock().unwrap().is_empty(), "the id is kept");
    assert_eq!(
        run(&exec, &message).await.code,
        Some(Code::BrokerRequestReplayed)
    );
    // As a batch step, it is not recorded `not_sent`: a resend would only be refused.
    let mut step: serde_json::Value =
        serde_json::from_slice(&approved(http_request(url, &["api.example.com"]))).unwrap();
    // Its own approval: the single call above spent the shared test nonce.
    step["nonce"] = serde_json::json!("AAAAAAAAAAAAAAAAAAAAAQ");
    let batch = serde_json::json!({
        "v": 1, "id": exec_support::ulid(), "org": exec_support::ORG,
        "project": exec_support::PROJECT, "steps": [{ "id": "a", "exec": step }],
    });
    let result = bma_exec::batch::run_json(&exec, &bytes(&batch)).await;
    let a = &result.steps[0];
    assert_eq!(
        a.result.as_ref().unwrap().code,
        Some(Code::HostTimeout),
        "{a:?}"
    );
    assert_eq!(a.meta.reason, None, "{a:?}");
    holder.abort();
}
