//! The breaker counts only what reached the upstream or failed to connect (review round 3, R3-1):
//! a call refused by a full pool tells nothing, so it neither closes an open breaker through its
//! trial nor resets a closed one's failures.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod exec_support;
mod pool_support;

use std::sync::Arc;
use std::time::Duration;

use bma_broker::pool::{Bounds, ManualClock, Site};
use bma_exec::pools::PoolsConfig;
use bma_exec::{ExecResult, Executor};
use bma_types::Code;
use exec_support::{bytes, executor, http_request};
use support::{BOUND_IP, Net, OTHER_IP, Pki, broker};

/// Connection A's host refuses every connection; connection B's answers after 30 s.
struct World {
    exec: Arc<Executor>,
    clock: Arc<ManualClock>,
    slow: pool_support::KeepAlive,
}

async fn world() -> World {
    let pki = Pki::new();
    let slow = pool_support::keep_alive(
        pki.server(&["api.example.com"], &[b"http/1.1"]),
        Duration::from_secs(30),
    )
    .await;
    let net = Arc::new(Net::default());
    net.answer("api.example.com", &[&[BOUND_IP]])
        .route(BOUND_IP, slow.addr)
        .answer("down.example.com", &[&[OTHER_IP]]);
    let clock = Arc::new(ManualClock::default());
    let mut config = PoolsConfig::new(Site::Sidecar);
    config.clock = clock.clone();
    // One connection in the whole process: B's call holding it leaves A's pool full.
    config.http = Bounds {
        ceiling: 1,
        org_cap: 1,
        ..Bounds::http(Site::Sidecar).with_acquire_wait(Duration::from_millis(100))
    };
    let exec = Arc::new(executor(broker(&net, &pki), "replica-a").with_pools(config));
    World { exec, clock, slow }
}

async fn on_a(exec: &Executor) -> ExecResult {
    let request = http_request("https://down.example.com/v1", &["down.example.com"]);
    exec.run_json(&bytes(&request)).await
}

/// B's call, holding the one connection until it is aborted.
async fn hold(world: &World) -> tokio::task::JoinHandle<ExecResult> {
    let mut request = http_request("https://api.example.com/v1", &["api.example.com"]);
    request["connection"]["id"] = serde_json::json!("0192f0c0-7777-7000-8000-00000000000b");
    let exec = world.exec.clone();
    let holder = tokio::spawn(async move { exec.run_json(&bytes(&request)).await });
    let reached = async {
        while world.slow.requests() == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(60), reached)
        .await
        .expect("B's call never reached its server");
    holder
}

fn is_full(result: &ExecResult) -> bool {
    result.code == Some(Code::HostTimeout) && result.meta.pool
}

#[tokio::test]
async fn a_trial_that_finds_the_pool_full_leaves_the_breaker_open() {
    let world = world().await;
    for _ in 0..5 {
        let failed = on_a(&world.exec).await;
        assert_eq!(failed.code, Some(Code::HostUnreachable), "{failed:?}");
    }
    assert!(
        on_a(&world.exec).await.meta.breaker,
        "five failures open it"
    );
    let holder = hold(&world).await;
    world.clock.advance(Duration::from_secs(34));
    let trial = on_a(&world.exec).await;
    assert!(is_full(&trial), "the trial met a full pool: {trial:?}");
    let next = on_a(&world.exec).await;
    assert!(
        next.meta.breaker,
        "nothing reached the upstream: still open: {next:?}"
    );
    holder.abort();
}

#[tokio::test]
async fn a_full_pool_does_not_reset_a_closed_breakers_failures() {
    let world = world().await;
    for _ in 0..4 {
        assert_eq!(on_a(&world.exec).await.code, Some(Code::HostUnreachable));
    }
    let holder = hold(&world).await;
    assert!(is_full(&on_a(&world.exec).await));
    holder.abort();
    let _ = holder.await;
    // The fifth connect failure opens it: the full pool in between did not count as a success.
    assert_eq!(on_a(&world.exec).await.code, Some(Code::HostUnreachable));
    let open = on_a(&world.exec).await;
    assert!(open.meta.breaker, "{open:?}");
}
