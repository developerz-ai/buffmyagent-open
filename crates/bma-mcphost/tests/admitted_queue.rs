//! One install runs at a time, and it takes minutes. A start that waits for it ends with its request
//! and gives back its place in the pool. Nothing of its server ran then: that is no failed start.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// As `runners.rs`: servers are counted and cleaned up through `/proc`.
#![cfg(target_os = "linux")]

mod support;

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bma_capability::{Cancel, Capability, Ctx, KillScope, Shutdown};
use bma_mcphost::PoolLimits;
use bma_mcphost::local;
use bma_mcphost::pin::Runner;
use serde_json::{Value, json};
use support::npm::{NpmFixture, Paused, marks, pausing};
use support::*;

/// The connection whose server is installed all that time.
const OTHER: &str = "0192f0c0-5555-7000-8000-000000000001";
const THIRD: &str = "0192f0c0-5555-7000-8000-000000000002";

const LONG: u64 = 20_000;
const SHORT: u64 = 200;

/// The cause of a refusal; none for an answer.
type Cause = Option<String>;

struct Queue {
    world: World,
    package: NpmFixture,
    paused: Paused,
}

impl Queue {
    async fn new(limits: PoolLimits) -> Self {
        let mut world = World::with(limits, |_| {});
        let package = NpmFixture::new(&world);
        for connection in [OTHER, CONNECTION, THIRD] {
            let body = list_body(connection, package.server(false));
            world.approve_sent("mcp.list", &body).await;
        }
        std::fs::remove_file(&package.log).unwrap();
        let paused = pausing(&world, "npm", "ci*");
        Self {
            world,
            package,
            paused,
        }
    }

    /// Lists the tools of `connection`'s server, within `deadline` milliseconds.
    async fn lists(&self, connection: &str, deadline: u64, cancel: Cancel) -> Cause {
        let server = self.package.server(false);
        self.lists_of(connection, server, deadline, cancel).await
    }

    async fn lists_of(
        &self,
        connection: &str,
        server: Value,
        deadline: u64,
        cancel: Cancel,
    ) -> Cause {
        let mut body = list_body(connection, server);
        body["limits"] = json!({ "deadline_ms": deadline });
        let ctx = Ctx {
            scope: &self.world.scope,
            cancel,
        };
        let Value::Object(body) = body else {
            unreachable!()
        };
        let answer = self.world.mcp.handle(&ctx, "mcp.list", body);
        let answer = tokio::time::timeout(Duration::from_secs(30), answer).await;
        let refused = answer.expect("it waits on and on").err()?;
        Some(
            refused
                .cause
                .map_or_else(|| format!("{:?}", refused.code), |cause| cause.to_string()),
        )
    }

    /// As [`Self::lists`] for [`CONNECTION`], once the other server is being installed.
    async fn waits(&self, cancel: Cancel) -> Cause {
        let reached = marks(&self.world).join("reached");
        assert!(procs::until(Duration::from_secs(20), || reached.exists()).await);
        self.lists(CONNECTION, LONG, cancel).await
    }

    /// Does `meanwhile` while the other server is installed, and lets that go on. `beside` may end
    /// after it.
    async fn during<T>(
        &self,
        beside: impl Future<Output = T>,
        meanwhile: impl Future<Output = ()>,
    ) -> T {
        let other = self.lists(OTHER, LONG, Cancel::never());
        let (other, beside, ()) = tokio::join!(other, beside, self.paused.during(meanwhile));
        assert_eq!(other, None);
        beside
    }

    /// How many installs began: each looks up first what the package needs.
    fn installs(&self) -> usize {
        let calls = self.package.calls();
        let began = calls.iter().filter(|call| call.starts_with("install"));
        began.count()
    }
}

impl Drop for Queue {
    fn drop(&mut self) {
        for server in self.world.mcp.servers() {
            self.world.cleanup.session(server.pid());
        }
    }
}

/// What was sent waits for its turn by then.
async fn a_while() {
    tokio::time::sleep(Duration::from_millis(400)).await;
}

/// Both places of this pool are taken: one by the install, and one by what waits for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_cancel_ends_the_wait_and_frees_the_place_at_once() {
    let queue = Queue::new(PoolLimits {
        max_servers: 2,
        ..test_limits()
    })
    .await;
    let (source, cancel) = Cancel::pair();
    let third = || queue.lists(THIRD, SHORT, Cancel::never());
    let meanwhile = async {
        a_while().await;
        assert_eq!(third().await.as_deref(), Some("full"));
        source.cancel();
        a_while().await;
        // It has a place now, and waits for the install in its turn.
        assert_eq!(third().await.as_deref(), Some("deadline"));
    };
    let ended = queue.during(queue.waits(cancel), meanwhile).await;
    assert_eq!(ended.as_deref(), Some("cancelled"));
    assert_eq!(queue.installs(), 1);
}

/// `mcp.stop` and the kill switch forget the server's slot. What waits in it ends at once, not when its
/// turn comes, and gives back its place in this pool of two. Nothing of it runs.
#[tokio::test(flavor = "multi_thread")]
async fn a_stop_reaches_a_start_that_waits() {
    for kill in [false, true] {
        let queue = Queue::new(PoolLimits {
            max_servers: 2,
            ..test_limits()
        })
        .await;
        let mcp = &queue.world.mcp;
        let (over, third) = (AtomicBool::new(false), || {
            queue.lists(THIRD, SHORT, Cancel::never())
        });
        let meanwhile = async {
            a_while().await;
            if kill {
                mcp.shutdown(&Shutdown::Kill(KillScope::All)).await;
                a_while().await;
                assert!(over.load(Ordering::SeqCst), "it waits for its turn");
                return;
            }
            assert_eq!(third().await.as_deref(), Some("full"));
            let ctx = Ctx {
                scope: &queue.world.scope,
                cancel: Cancel::never(),
            };
            let body = serde_json::from_value(json!({ "connection": CONNECTION })).unwrap();
            mcp.handle(&ctx, "mcp.stop", body).await.unwrap();
            a_while().await;
            assert!(over.load(Ordering::SeqCst), "it waits for its turn");
            assert_eq!(third().await.as_deref(), Some("deadline"));
        };
        // The kill switch ends the install of the other one too.
        let other = queue.lists(OTHER, LONG, Cancel::never());
        let waits = async {
            let ended = queue.waits(Cancel::never()).await;
            over.store(true, Ordering::SeqCst);
            ended
        };
        let (_, ended, ()) = tokio::join!(other, waits, queue.paused.during(meanwhile));
        assert_eq!(ended.as_deref(), Some("stopped"), "kill: {kill}");
        assert_eq!(queue.installs(), 1, "kill: {kill}");
    }
}

/// The breaker opens after five starts that failed, and none of these began.
#[tokio::test(flavor = "multi_thread")]
async fn requests_that_ran_into_their_deadline_are_no_failed_starts() {
    let queue = Queue::new(test_limits()).await;
    let meanwhile = async {
        for at in 0..5 {
            let ended = queue.lists(CONNECTION, SHORT, Cancel::never()).await;
            assert_eq!(ended.as_deref(), Some("deadline"), "call {at}");
        }
        assert_eq!(queue.installs(), 1);
    };
    queue.during(async {}, meanwhile).await;
    let sixth = queue.lists(CONNECTION, LONG, Cancel::never()).await;
    assert_eq!(sixth, None);
}

/// What the wait took is not given again to a server that never answers its first message, nor to one
/// that never says what tools it has.
#[tokio::test(flavor = "multi_thread")]
async fn a_list_ends_at_its_deadline_however_long_it_waited() {
    for (mode, cause) in [("never", "start"), ("deaf", "deadline")] {
        let mut queue = Queue::new(PoolLimits {
            start_timeout: Duration::from_secs(30),
            ..test_limits()
        })
        .await;
        let mut server = queue.package.server(false);
        server["args"] = json!([mode]);
        let sent = list_body(CONNECTION, server.clone());
        queue.world.approve_sent("mcp.list", &sent).await;
        let list = async {
            a_while().await;
            let since = Instant::now();
            let ended = queue.lists_of(CONNECTION, server, 6_000, Cancel::never());
            (ended.await, since.elapsed())
        };
        let waited = tokio::time::sleep(Duration::from_millis(3_000));
        let (ended, took) = queue.during(list, waited).await;
        assert_eq!(ended.as_deref(), Some(cause), "{mode}");
        // With a time of its own for what came after the wait, it would end after 9 seconds.
        assert!(took < Duration::from_millis(8_500), "{mode}: {took:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_start_refused_when_its_turn_comes_is_no_failed_start() {
    let queue = Queue::new(test_limits()).await;
    let settings = &queue.world.scope.dirs.enrolment;
    let turns = |on| assert!(local::set_runner(settings, Runner::Npx, on).unwrap());
    // The install that runs has asked for the last time by then: no script of it is to run.
    let meanwhile = async {
        a_while().await;
        turns(false);
    };
    let other = queue.lists(OTHER, LONG, Cancel::never());
    let waits = queue.waits(Cancel::never());
    let (_, ended, ()) = tokio::join!(other, waits, queue.paused.during(meanwhile));
    assert_eq!(ended.as_deref(), Some("runner_off"));
    turns(true);
    let next = queue.lists(CONNECTION, LONG, Cancel::never()).await;
    assert_eq!(next, None);
}
