//! An approved call and a full pool (review round 3, R3-3): an `mcp_http` call takes its session
//! before its approval is spent, so a full session pool keeps the approval for the retry; an
//! `http` call whose approval was spent before its pool was found full says so with
//! `meta.reason` `approval_spent`, so the app asks for a new approval instead of a retry.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod exec_support;
mod mcp_support;
mod pool_support;

use std::sync::Arc;
use std::time::Duration;

use bma_broker::pool::{Bounds, Site};
use bma_exec::pools::PoolsConfig;
use bma_types::Code;
use serde_json::{Value, json};
use support::{BOUND_IP, Net, Pki, broker, chunked};

const HOST: &str = "mcp.example.com";

fn approved(mut request: Value) -> Value {
    request["approval"] = json!({ "proof": "made-up" });
    request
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
async fn an_approved_mcp_call_that_finds_the_session_pool_full_keeps_its_approval() {
    let (pki, net) = (Pki::new(), Arc::new(Net::default()));
    // Every answer comes after a pause: the first call holds the one session meanwhile.
    let handler: support::Handler = Arc::new(|_| {
        let mut parts = chunked(200, &[("content-type", "application/json")], &[b"{}"]);
        parts.insert(1, Vec::new());
        parts
    });
    let server = mcp_support::serve(&net, &pki, HOST, BOUND_IP, handler).await;
    let mut config = PoolsConfig::new(Site::Sidecar);
    config.mcp = Bounds {
        max_per_key: 1,
        ..Bounds::mcp(Site::Sidecar).with_acquire_wait(Duration::from_millis(100))
    };
    let exec = Arc::new(mcp_support::executor(broker(&net, &pki)).with_pools(config));
    let url = format!("https://{HOST}/mcp");
    let holder = {
        let (exec, request) = (
            exec.clone(),
            mcp_support::mcp_request(&url, &[], b"{}", &[HOST]),
        );
        tokio::spawn(async move { mcp_support::run(&exec, &request).await })
    };
    until(|| server.requests().len() == 1).await;
    let request = approved(mcp_support::mcp_request(&url, &[], b"{}", &[HOST]));
    let full = mcp_support::run(&exec, &request).await;
    assert_eq!(full.code, Some(Code::HostTimeout), "{full:?}");
    assert!(
        full.meta.pool,
        "nothing was spent: a retry is offered: {full:?}"
    );
    assert_eq!(holder.await.unwrap().code, None);
    let retried = mcp_support::run(&exec, &request).await;
    assert_eq!(retried.code, None, "the approval was kept: {retried:?}");
    assert_eq!(server.requests().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approved_http_call_spent_before_a_full_pool_says_so() {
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
        ..Bounds::http(Site::Sidecar).with_acquire_wait(Duration::from_millis(100))
    };
    let exec = Arc::new(exec_support::executor(broker(&net, &pki), "replica-a").with_pools(config));
    let url = "https://api.example.com/v1";
    let holder = {
        let exec = exec.clone();
        let request = exec_support::bytes(&exec_support::http_request(url, &["api.example.com"]));
        tokio::spawn(async move { exec.run_json(&request).await })
    };
    until(|| slow.requests() == 1).await;
    let request = approved(exec_support::http_request(url, &["api.example.com"]));
    let full = exec.run_json(&exec_support::bytes(&request)).await;
    assert_eq!(full.code, Some(Code::HostTimeout), "{full:?}");
    assert!(!full.meta.pool, "{full:?}");
    assert_eq!(
        full.meta.reason.as_deref(),
        Some("approval_spent"),
        "{full:?}"
    );
    holder.abort();
}
