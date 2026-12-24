//! An admitted request id is released, in memory and in the admission's ledger, only when its
//! call was refused before it wrote anything upstream (a full pool or lane, an open breaker):
//! the retry that refusal asks for runs. Once anything of a call was sent, its id is never
//! released, even when a later hop is refused for a full pool: that refusal no longer claims
//! `meta.pool`, and the executor saw the first hop written.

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
use bma_exec::ExecResult;
use bma_exec::pools::PoolsConfig;
use bma_types::Code;
use exec_support::{TestKeyring, bytes, executor, http_request};
use support::{BOUND_IP, Net, OTHER_IP, Pki, Recorded, Server, broker, reply};

#[tokio::test]
async fn an_open_breaker_releases_the_id_and_its_retry_is_admitted() {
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
    let mut config = PoolsConfig::new(Site::Sidecar);
    config.clock = Arc::new(ManualClock::default());
    let ledger = Arc::new(Ledger::default());
    let exec = executor(broker(&net, &pki), "replica-a")
        .with_pools(config)
        .with_admission(ledger.clone());
    let call = || {
        bytes(&http_request(
            "https://api.example.com/v1",
            &["api.example.com"],
        ))
    };
    // Five answers of 503, each sent: their ids stay taken.
    for _ in 0..5 {
        let message = call();
        assert_eq!(run(&exec, &message).await.code, None);
        assert_eq!(
            run(&exec, &message).await.code,
            Some(Code::BrokerRequestReplayed)
        );
    }
    let message = call();
    let open = run(&exec, &message).await;
    assert!(open.meta.breaker, "{open:?}");
    let id = serde_json::from_slice::<serde_json::Value>(&message).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(ledger.released(&id), "nothing was sent: the id is released");
    let retried = run(&exec, &message).await;
    assert_ne!(
        retried.code,
        Some(Code::BrokerRequestReplayed),
        "{retried:?}"
    );
    assert!(
        retried.meta.breaker,
        "the retry was admitted and met the breaker again"
    );
    assert_eq!(server.requests(), 5, "an open breaker sends nothing");
}

/// A call whose first hop is sent and whose redirect finds the pool full, then its retry under
/// the same id. With `ledger`, the executor tells it of every admission and release.
async fn sent_then_full(ledger: Option<Arc<Ledger>>) -> (ExecResult, ExecResult, usize) {
    let pki = Pki::new();
    let net = Arc::new(Net::default());
    // `api` redirects to `other`, whose only pooled connection another call holds.
    let redirect: support::Handler =
        Arc::new(|_: &Recorded| reply(302, &[("location", "https://other.example.com/x")], b""));
    let api = Server::start(pki.server(&["api.example.com"], &[b"http/1.1"]), redirect).await;
    net.answer("api.example.com", &[&[BOUND_IP]])
        .route(BOUND_IP, api.addr);
    let slow = pool_support::keep_alive(
        pki.server(&["other.example.com"], &[b"http/1.1"]),
        Duration::from_secs(30),
    )
    .await;
    net.answer("other.example.com", &[&[OTHER_IP]])
        .route(OTHER_IP, slow.addr);
    let mut config = PoolsConfig::new(Site::Sidecar);
    config.http = Bounds {
        max_per_key: 1,
        ..Bounds::http(Site::Sidecar).with_acquire_wait(Duration::from_millis(200))
    };
    let mut exec = executor(broker(&net, &pki), "replica-a").with_pools(config);
    if let Some(ledger) = ledger {
        exec = exec.with_admission(ledger);
    }
    let exec = Arc::new(exec);
    let hosts = ["api.example.com", "other.example.com"];
    let holder = {
        let exec = exec.clone();
        let message = bytes(&http_request("https://other.example.com/hold", &hosts));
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
    let message = bytes(&http_request("https://api.example.com/start", &hosts));
    let refused = run(&exec, &message).await;
    let retried = run(&exec, &message).await;
    holder.abort();
    (refused, retried, api.requests().len())
}

#[tokio::test]
async fn a_full_pool_after_a_hop_was_sent_never_frees_the_id() {
    let (refused, retried, sent) = sent_then_full(None).await;
    assert_eq!(refused.code, Some(Code::HostTimeout), "{refused:?}");
    assert_eq!(
        refused.meta.retry_after_ms,
        Some(200),
        "the second hop found the pool full"
    );
    assert!(
        !refused.meta.pool,
        "a hop was sent: the refusal does not say nothing was"
    );
    assert_eq!(
        sent, 1,
        "the first hop was sent, and the retry sent nothing"
    );
    assert_eq!(
        retried.code,
        Some(Code::BrokerRequestReplayed),
        "{retried:?}"
    );
}

#[tokio::test]
async fn a_full_pool_after_a_hop_was_sent_never_releases_the_id() {
    let ledger = Arc::new(Ledger::default());
    let (refused, retried, sent) = sent_then_full(Some(ledger.clone())).await;
    assert_eq!(refused.meta.retry_after_ms, Some(200), "{refused:?}");
    assert_eq!(sent, 1);
    assert_eq!(retried.code, Some(Code::BrokerRequestReplayed));
    assert!(
        ledger.released.lock().unwrap().is_empty(),
        "a call that sent a hop is never released"
    );
}

/// The executor of a test call (`with_keyring`) has a replay record of its own, and still asks
/// the host's admission: an id the host admitted once runs nowhere again.
#[tokio::test]
async fn an_executor_with_another_keyring_asks_the_same_admission() {
    let (net, pki) = (Arc::new(Net::default()), Pki::new());
    let ledger = Arc::new(Ledger::default());
    let exec = executor(broker(&net, &pki), "replica-a").with_admission(ledger.clone());
    let message = bytes(&http_request(
        "https://api.example.com/v1",
        &["api.example.com"],
    ));
    let id = serde_json::from_slice::<serde_json::Value>(&message).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    ledger.held.lock().unwrap().insert(id);
    let other = exec.with_keyring(Arc::new(TestKeyring));
    assert_eq!(
        run(&other, &message).await.code,
        Some(Code::BrokerRequestReplayed)
    );
    assert!(net.dialed.lock().unwrap().is_empty());
}
