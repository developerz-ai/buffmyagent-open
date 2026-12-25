//! Pools by security scope (slice 19): a drain on evict ends a call in flight within the hard
//! stop and closes idle connections at once; a full pool makes the ninth call wait, then refuses
//! it with `retry_after_ms`; the breaker opens after 5 failures and half-opens on a fake clock.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod exec_support;
mod pool_support;

use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use bma_broker::pool::{Bounds, DrainScope, ManualClock, Site};
use bma_exec::pools::PoolsConfig;
use bma_exec::work::WorkFacts;
use bma_exec::{ExecResult, Executor, Status};
use bma_types::{Code, ConnectionId, OrgId};
use bma_vault::Injection;
use exec_support::{ORG, bytes, executor, http_request, item_id, sealed_value, with_secret};
use pool_support::{KeepAlive, keep_alive};
use support::{BOUND_IP, Net, Pki, broker};

const HOST: &str = "api.example.com";
const URL: &str = "https://api.example.com/v1/me";

async fn world(delay: Duration) -> (Arc<Net>, Pki, KeepAlive) {
    let pki = Pki::new();
    let server = keep_alive(pki.server(&[HOST], &[b"http/1.1"]), delay).await;
    let net = Arc::new(Net::default());
    net.answer(HOST, &[&[BOUND_IP]])
        .route(BOUND_IP, server.addr);
    (net, pki, server)
}

fn secret_call() -> serde_json::Value {
    let item = item_id(1);
    let sealed = sealed_value(item, b"canary-pool-bearer-0001", &[HOST], Injection::Bearer);
    with_secret(http_request(URL, &[]), item, vec![sealed])
}

fn evict_scope() -> DrainScope {
    DrainScope {
        org: Some(OrgId::from_str(ORG).unwrap()),
        connection: None,
        items: vec![item_id(1)],
    }
}

/// The server sees its connections go: it counts them closed once it reads the end, bounded.
async fn closes(server: &KeepAlive) {
    let closed = async {
        while server.open() != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(30), closed)
        .await
        .expect("the server saw its connection close");
}

async fn run(exec: &Executor, request: &serde_json::Value) -> ExecResult {
    exec.run_json(&bytes(request)).await
}

#[tokio::test]
async fn drain_on_evict_closes_idle_at_once_and_a_call_in_flight_within_5_s() {
    let (net, pki, server) = world(Duration::from_secs(30)).await;
    let exec = Arc::new(executor(broker(&net, &pki), "replica-a"));
    let in_flight = {
        let exec = exec.clone();
        tokio::spawn(async move { run(&exec, &secret_call()).await })
    };
    let arrived = async {
        while server.requests() == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(60), arrived)
        .await
        .expect("the call reached the server");
    let started = Instant::now();
    let report = exec.drain(&evict_scope()).await;
    let took = started.elapsed();
    // The hard stop, with slack for a slow runner: far short of the call's own 30 s answer.
    assert!(
        took < bma_exec::pools::HARD_STOP + Duration::from_secs(3),
        "drain took {took:?}"
    );
    assert_eq!(report.in_use, 1);
    assert_eq!(report.stopped, 1);
    let result = in_flight.await.unwrap();
    assert_eq!(result.code, Some(Code::BrokerDraining), "{result:?}");
    assert_eq!(result.cause.as_deref(), Some("drained"));
    let pools = exec.pools().snapshot();
    assert_eq!(pools.http.in_use, 0);
    assert_eq!(pools.http.idle, 0);
    assert_eq!(pools.http.closed_drain, 1);
    // The server sees its connection go.
    closes(&server).await;
}

#[tokio::test]
async fn drain_stops_a_call_in_scope_that_holds_no_pooled_entry() {
    let (net, pki, _server) = world(Duration::ZERO).await;
    let mut config = PoolsConfig::new(Site::Sidecar);
    config.hard_stop = Duration::from_millis(200);
    let exec = executor(broker(&net, &pki), "replica-a").with_pools(config);
    // Registered, as a call waiting for its lane or resolving is, with no pool entry held.
    let entered = exec.pools().works.enter(WorkFacts {
        org: OrgId::from_str(ORG).unwrap(),
        connection: ConnectionId::from_str(exec_support::CONNECTION).unwrap(),
        items: vec![item_id(1)],
        actor: "user:0192f0c0-4444-7000-8000-000000000004".into(),
        person: None,
        membership: None,
        grant: None,
        project: exec_support::PROJECT.into(),
        run: None,
    });
    let report = exec.drain(&evict_scope()).await;
    assert_eq!(report.in_use, 0);
    assert_eq!(report.stopped, 1);
    assert_eq!(entered.stop.stopped().await, Code::BrokerDraining);
}

#[tokio::test]
async fn drain_closes_an_idle_connection_at_once() {
    let (net, pki, server) = world(Duration::ZERO).await;
    let exec = executor(broker(&net, &pki), "replica-a");
    assert_eq!(run(&exec, &secret_call()).await.status, Status::Ok);
    assert_eq!(run(&exec, &secret_call()).await.status, Status::Ok);
    assert_eq!(
        server.accepted(),
        1,
        "the second call reused the connection"
    );
    assert_eq!(exec.pools().snapshot().http.idle, 1);
    let report = exec.drain(&evict_scope()).await;
    assert_eq!(report.in_use, 0);
    assert_eq!(exec.pools().snapshot().http.idle, 0);
    closes(&server).await;
    assert_eq!(run(&exec, &secret_call()).await.status, Status::Ok);
    assert_eq!(server.accepted(), 2, "a drained connection is never reused");
}

#[tokio::test]
async fn the_ninth_concurrent_call_waits_then_gets_retry_after_ms() {
    // The eight calls are answered after 10 s: the ninth's refusal comes far sooner, with room
    // for a slow runner's handshakes.
    let (net, pki, server) = world(Duration::from_secs(10)).await;
    let wait = Duration::from_millis(500);
    let mut config = PoolsConfig::new(Site::Sidecar);
    config.http = Bounds::http(Site::Sidecar).with_acquire_wait(wait);
    // Wider than 8 so the pool, not the lane, is what fills.
    config.lane_width = 16;
    let exec = Arc::new(executor(broker(&net, &pki), "replica-a").with_pools(config));
    let calls: Vec<_> = (0..9)
        .map(|_| {
            let exec = exec.clone();
            tokio::spawn(async move {
                let started = Instant::now();
                (run(&exec, &secret_call()).await, started.elapsed())
            })
        })
        .collect();
    let mut full = Vec::new();
    let mut ok = 0;
    for call in calls {
        let (result, took) = call.await.unwrap();
        match result.status {
            Status::Ok => ok += 1,
            _ => full.push((result, took)),
        }
    }
    assert_eq!(ok, 8);
    assert_eq!(full.len(), 1);
    let (refused, took) = &full[0];
    assert_eq!(refused.code, Some(Code::HostTimeout), "{refused:?}");
    assert!(refused.meta.pool);
    assert_eq!(refused.meta.retry_after_ms, Some(500));
    assert!(*took >= wait, "it waited for room: {took:?}");
    assert!(*took < Duration::from_secs(10), "and not for a call to end");
    assert_eq!(server.accepted(), 8);
    let text = serde_json::to_value(refused).unwrap();
    assert_eq!(text["meta"]["pool"], true);
    assert_eq!(exec.pools().snapshot().http.acquire_timeouts, 1);
}

#[tokio::test]
async fn the_breaker_opens_after_5_failures_and_half_opens_on_a_fake_clock() {
    let (net, pki, server) = world(Duration::ZERO).await;
    server.status.store(503, Ordering::SeqCst);
    let clock = Arc::new(ManualClock::default());
    let mut config = PoolsConfig::new(Site::Sidecar);
    config.clock = clock.clone();
    let exec = executor(broker(&net, &pki), "replica-a").with_pools(config);
    for _ in 0..5 {
        let result = run(&exec, &secret_call()).await;
        assert_eq!(result.status, Status::Ok);
        assert_eq!(result.http.unwrap().status, 503);
    }
    let open = run(&exec, &secret_call()).await;
    assert_eq!(open.code, Some(Code::HostTimeout), "{open:?}");
    assert!(open.meta.breaker && !open.meta.pool);
    let retry = open.meta.retry_after_ms.unwrap();
    assert!(
        (30_000..=33_000).contains(&retry),
        "30 s plus jitter: {retry}"
    );
    assert_eq!(server.requests(), 5, "an open breaker sends nothing");
    // 29 s later: still open.
    clock.advance(Duration::from_secs(29));
    assert!(run(&exec, &secret_call()).await.meta.breaker);
    // Past 30 s and the jitter: one trial goes; it fails, so the breaker opens again.
    clock.advance(Duration::from_secs(5));
    assert_eq!(run(&exec, &secret_call()).await.status, Status::Ok);
    assert_eq!(server.requests(), 6);
    assert!(run(&exec, &secret_call()).await.meta.breaker);
    // The next trial succeeds and closes it.
    server.status.store(200, Ordering::SeqCst);
    clock.advance(Duration::from_secs(34));
    assert_eq!(run(&exec, &secret_call()).await.http.unwrap().status, 200);
    assert_eq!(run(&exec, &secret_call()).await.http.unwrap().status, 200);
    assert_eq!(server.requests(), 8);
    assert_eq!(exec.pools().snapshot().breakers_opened, 2);
}

#[tokio::test]
async fn cancel_stops_only_that_actors_or_grants_work() {
    use bma_exec::work::Cancel;
    const OTHER: &str = "0192f0c0-4444-7000-8000-0000000000aa";
    const GRANT: &str = "0192f0c0-6666-7000-8000-000000000006";
    let (net, pki, _server) = world(Duration::from_secs(30)).await;
    let exec = Arc::new(executor(broker(&net, &pki), "replica-a"));
    let mut grant_call = secret_call();
    grant_call["actor"]["grant"] = serde_json::json!(GRANT);
    let mut other_call = secret_call();
    other_call["actor"]["person"] = serde_json::json!(OTHER);
    let calls: Vec<_> = [grant_call, other_call]
        .into_iter()
        .map(|request| {
            let exec = exec.clone();
            tokio::spawn(async move { run(&exec, &request).await })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let org = OrgId::from_str(ORG).unwrap();
    let malformed = Cancel {
        org,
        actor: None,
        grant: None,
        membership: None,
    };
    assert!(exec.cancel(&malformed).is_err());
    let by_grant = Cancel {
        org,
        actor: None,
        grant: Some(GRANT.into()),
        membership: None,
    };
    assert_eq!(exec.cancel(&by_grant).unwrap(), 1);
    let [grant_call, other_call]: [_; 2] = calls.try_into().unwrap();
    let cancelled = grant_call.await.unwrap();
    assert_eq!(
        cancelled.code,
        Some(Code::SecretNotGranted),
        "{cancelled:?}"
    );
    assert_eq!(cancelled.cause.as_deref(), Some("cancelled"));
    assert!(!other_call.is_finished(), "the other person's call runs on");
    let by_actor = Cancel {
        org,
        actor: Some(format!("user:{OTHER}")),
        grant: None,
        membership: None,
    };
    assert_eq!(exec.cancel(&by_actor).unwrap(), 1);
    assert_eq!(other_call.await.unwrap().code, Some(Code::SecretNotGranted));
}
