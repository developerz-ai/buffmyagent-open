//! The pool: one process per (connection, pin), reused while warm, stopped when idle on the
//! injected clock, stopped by an eviction of a secret in its environment, at most 16 per
//! enrolment, with backoff and a breaker for servers that do not start.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Servers are counted and cleaned up through `/proc` (tests/support/procs.rs), and bma-proc's
// supervision is proven on Linux only (no /proc on macOS, no spawner on Windows yet).
#![cfg(target_os = "linux")]

mod support;

use std::time::{Duration, Instant};

use bma_capability::{Cancel, Capability, Ctx, Shutdown};
use bma_types::Code;
use bma_vault::Injection;
use serde_json::json;
use support::procs::in_session;
use support::*;

#[tokio::test(flavor = "multi_thread")]
async fn two_calls_reuse_one_process() {
    let mut world = World::new();
    let server = world.binary("normal");
    let first = world
        .send("mcp.call", call_body(CONNECTION, server.clone(), "hello"))
        .await
        .unwrap();
    let second = world
        .send("mcp.call", call_body(CONNECTION, server, "hello"))
        .await
        .unwrap();
    assert_eq!(text_of(&first), text_of(&second));
    assert_eq!(world.mcp.servers().len(), 1);
    assert_eq!(world.mcp.probe().mcp_active, 1);
    let program = support::procs::program_of(world.mcp.servers()[0].pid()).unwrap();
    assert_eq!(text_of(&first), format!("hello from {program}"));
    assert_eq!(first["flags"], json!(["untrusted_content"]));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_idle_server_stops_on_the_fake_clock() {
    let mut world = World::new();
    let server = world.binary("normal");
    let first = world
        .send("mcp.call", call_body(CONNECTION, server.clone(), "hello"))
        .await
        .unwrap();
    let pid = world.mcp.servers()[0].pid();
    world.clock.advance(Duration::from_secs(9 * 60));
    assert_eq!(world.mcp.reap_idle().await, 0);
    assert!(!in_session(pid).is_empty());
    world.clock.advance(Duration::from_secs(61));
    assert_eq!(world.mcp.reap_idle().await, 1);
    assert!(
        in_session(pid).is_empty(),
        "the idle server's group is gone"
    );
    assert_eq!(world.mcp.probe().mcp_active, 0);
    // The next call starts a fresh one.
    let again = world
        .send("mcp.call", call_body(CONNECTION, server, "hello"))
        .await
        .unwrap();
    assert_ne!(text_of(&again), text_of(&first));
}

#[tokio::test(flavor = "multi_thread")]
async fn evicting_a_secret_in_its_environment_stops_it_within_5_seconds() {
    let mut world = World::new();
    let connection: bma_types::ConnectionId = CONNECTION.parse().unwrap();
    let marker = bma_exec::stdio_env::marker(connection);
    let secret = canary();
    let item = item_id(1);
    let items = vec![sealed(
        item,
        secret.as_bytes(),
        &[&marker],
        Injection::Env {
            name: "API_TOKEN".into(),
        },
    )];
    let mut server = world.binary("normal");
    server["env"] =
        json!([{ "name": "API_TOKEN", "reference": "bma://token", "item": item.to_string() }]);
    let mut body = call_body(CONNECTION, server.clone(), "hello");
    body["items"] = json!(items);
    world.send("mcp.call", body).await.unwrap();
    // A server without the item is not touched.
    let other = world.binary("normal");
    world
        .send("mcp.call", call_body(OTHER_CONNECTION, other, "hello"))
        .await
        .unwrap();
    let pids: Vec<i32> = world.mcp.servers().iter().map(|s| s.pid()).collect();
    let started = Instant::now();
    let stopped = world.mcp.shutdown(&Shutdown::Evict(vec![item])).await;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert_eq!((stopped.stopped >= 1, stopped.survivors), (true, 0));
    let alive: Vec<bool> = pids
        .iter()
        .map(|pid| !in_session(*pid).is_empty())
        .collect();
    assert_eq!(
        alive.iter().filter(|a| **a).count(),
        1,
        "only the other server is left"
    );
    assert_eq!(world.mcp.probe().mcp_active, 1);
}

fn connection(n: usize) -> String {
    format!("0192f0c0-5555-7000-8000-{n:012x}")
}

#[tokio::test(flavor = "multi_thread")]
async fn the_seventeenth_server_is_busy_with_a_retry_time() {
    let mut world = World::new();
    for n in 0..16 {
        let server = world.binary("normal");
        world
            .send("mcp.list", list_body(&connection(n), server))
            .await
            .unwrap();
    }
    assert_eq!(world.mcp.probe().mcp_active, 16);
    let server = world.binary("normal");
    let busy = world
        .send("mcp.list", list_body(&connection(16), server))
        .await
        .unwrap_err();
    assert_eq!(busy.code, Code::HelperBusy);
    assert_eq!(busy.cause.as_deref(), Some("full"));
    let retry: u64 = busy
        .meta
        .iter()
        .find(|(k, _)| *k == "retry_after_ms")
        .unwrap()
        .1
        .parse()
        .unwrap();
    assert!(retry > 0 && retry <= 600_000, "{retry}");
    // The kill switch stops all of them, by group, and says so.
    let pids: Vec<i32> = world.mcp.servers().iter().map(|s| s.pid()).collect();
    let stopped = world
        .mcp
        .shutdown(&Shutdown::Kill(bma_capability::KillScope::All))
        .await;
    assert_eq!(stopped.survivors, 0);
    assert!(stopped.stopped >= 16);
    assert!(pids.iter().all(|pid| in_session(*pid).is_empty()));
    assert_eq!(world.mcp.probe().mcp_active, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_never_starts_backs_off_then_opens_the_breaker() {
    let limits = bma_mcphost::PoolLimits {
        start_timeout: Duration::from_millis(300),
        ..test_limits()
    };
    let mut world = World::with(limits, |_| {});
    let server = world.binary("never");
    let first = world
        .send("mcp.list", list_body(CONNECTION, server.clone()))
        .await
        .unwrap_err();
    assert_eq!(
        (first.code, first.cause.as_deref()),
        (Code::HelperTimeout, Some("start"))
    );
    let mut waits = Vec::new();
    for _ in 0..4 {
        let busy = world
            .send("mcp.list", list_body(CONNECTION, server.clone()))
            .await
            .unwrap_err();
        assert_eq!(
            (busy.code, busy.cause.as_deref()),
            (Code::HelperBusy, Some("backoff"))
        );
        let wait: u64 = busy.meta[0].1.parse().unwrap();
        waits.push(wait);
        world.clock.advance(Duration::from_millis(wait));
        let failed = world
            .send("mcp.list", list_body(CONNECTION, server.clone()))
            .await
            .unwrap_err();
        assert_eq!(failed.code, Code::HelperTimeout);
    }
    assert_eq!(waits, [1000, 2000, 4000, 8000]);
    let open = world
        .send("mcp.list", list_body(CONNECTION, server.clone()))
        .await
        .unwrap_err();
    assert_eq!(
        (open.code, open.cause.as_deref()),
        (Code::HelperBusy, Some("breaker"))
    );
    assert!(world.mcp.servers().iter().all(|s| !s.alive()));
    // `mcp.stop` of the connection closes the breaker.
    world
        .send("mcp.stop", json!({ "connection": CONNECTION }))
        .await
        .unwrap();
    let again = world
        .send("mcp.list", list_body(CONNECTION, server))
        .await
        .unwrap_err();
    assert_eq!(again.code, Code::HelperTimeout);
}

/// A server ran each time. Who ends every start of it meets the same wait as one that fails.
#[tokio::test(flavor = "multi_thread")]
async fn starts_cancelled_after_their_spawn_open_the_breaker() {
    let mut world = World::new();
    let body = list_body(CONNECTION, world.binary("never"));
    world.approve_sent("mcp.list", &body).await;
    for at in 0..5 {
        let (source, cancel) = Cancel::pair();
        let ctx = Ctx {
            scope: &world.scope,
            cancel,
        };
        let list = world
            .mcp
            .handle(&ctx, "mcp.list", body.as_object().unwrap().clone());
        let runs = || world.mcp.servers().iter().any(|server| server.alive());
        let cancels = async {
            assert!(support::procs::until(Duration::from_secs(10), runs).await);
            source.cancel();
        };
        let (ended, ()) = tokio::join!(list, cancels);
        let cause = ended.unwrap_err().cause;
        assert_eq!(cause.as_deref(), Some("cancelled"), "start {at}");
        if at < 4 {
            world.clock.advance(Duration::from_secs(60));
        }
    }
    let open = world.send("mcp.list", body).await.unwrap_err();
    assert_eq!(open.cause.as_deref(), Some("breaker"));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_spec_numbers_are_the_defaults() {
    let limits = bma_mcphost::PoolLimits::default();
    assert_eq!(limits.max_servers, 16);
    assert_eq!(limits.idle, Duration::from_secs(600));
    assert_eq!(limits.start_timeout, Duration::from_secs(30));
    assert_eq!(
        (limits.backoff_first, limits.backoff_max),
        (Duration::from_secs(1), Duration::from_secs(60))
    );
    assert_eq!(limits.breaker_after, 5);
}
