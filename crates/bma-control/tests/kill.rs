//! The kill switch end to end: a `kill` frame through the daemon's dispatch, the `kill`
//! capability of this crate, `Host::stop` fanned out to every capability. Processes are counted
//! from `/proc` by session, never from what the helper believes.
//!
//! What is real here: 2 runs (one with a delegate), each a child started through `bma_proc` and
//! held by the scripted capability of `support::fixture`; a run that ignores TERM and forks again
//! during the kill; and 3 stdio servers of the helper's own `McpHost` (`105/09`), started by
//! `mcp.list` frames through the dispatch (`support::stdio`), each ignoring INT and TERM with a
//! child of its own. `watch.*` is `104/21`'s and not built. The long SQL query is `kill_sql.rs`
//! (a real database when one is configured) and a stand-in task here.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

mod support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use bma_capability::{Cancel, Host};
use bma_daemon::dispatch::handle;
use serde_json::{Value, json};
use support::procs::{Cleanup, alive, in_session, sh, spawner, until};
use support::{ORG_A, ORG_B, World, fixture, frame};

const STUBBORN: &str = "trap '' INT TERM; sleep 600 & sleep 600";
/// Ignores INT and TERM and keeps forking children that ignore them too.
const FORKER: &str =
    "trap '' INT TERM; while :; do sh -c 'trap \"\" INT TERM; sleep 600' & sleep 0.05; done";
const P1: &str = "0192f0c0-2222-7000-8000-0000000000a1";
const P2: &str = "0192f0c0-2222-7000-8000-0000000000a2";

/// Starts, on `ctx`'s fixture: `run-a` (project P1) with delegate `run-a-d`, `run-b` (project P2,
/// the forker), and a long query stand-in; and 3 real stdio servers. Returns every session.
async fn busy(
    world: &World,
    ctx: &Arc<bma_daemon::EnrolmentCtx>,
    cleanup: &mut Cleanup,
) -> Vec<i32> {
    let fx = fixture::of(&ctx.dirs.state);
    let spawner = spawner();
    let dir = world.dir.path();
    let mut sessions = Vec::new();
    for (run, parent, project, script) in [
        ("run-a", None, P1, STUBBORN),
        ("run-a-d", Some("run-a"), P1, STUBBORN),
        ("run-b", None, P2, FORKER),
    ] {
        let child = spawner.spawn(run, sh(dir, run, script)).unwrap();
        cleanup.session(child.pid());
        sessions.push(fx.start_run(run, parent, project, child));
    }
    for session in support::stdio::servers(ctx, dir, 3).await {
        cleanup.session(session);
        sessions.push(session);
    }
    let query = tokio::spawn(tokio::time::sleep(Duration::from_secs(600)));
    *fx.query.lock().unwrap() = Some(query);
    for session in &sessions {
        assert!(until(Duration::from_secs(5), || !in_session(*session).is_empty()).await);
    }
    sessions
}

async fn kill(ctx: &Arc<bma_daemon::EnrolmentCtx>, body: Value) -> Value {
    let reply = handle(ctx, frame("kill", body), Cancel::never()).await;
    assert_eq!(reply["ok"], true, "{reply}");
    reply["body"].clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kill_leaves_no_process_by_proc_and_counts_each_capability() {
    support::stdio::configure();
    let world = World::new();
    world.seed("acme", ORG_A, Vec::new(), None);
    let ctx = world.open("acme");
    let mut cleanup = Cleanup::default();
    let sessions = busy(&world, &ctx, &mut cleanup).await;
    // The forker has had time to fork.
    assert!(
        until(Duration::from_secs(5), || in_session(sessions[2]).len()
            >= 3)
        .await
    );

    let started = Instant::now();
    let answer = kill(
        &ctx,
        json!({ "scope": "all", "by": "person-1", "reason": "panic button" }),
    )
    .await;
    let took = started.elapsed();
    // Counted the moment the answer is out: nothing to wait for.
    assert_eq!(alive(&sessions), 0, "a process survived the kill: {answer}");
    assert!(took < Duration::from_secs(5), "{took:?}");
    assert_eq!(answer["done"], true, "{answer}");
    assert_eq!(answer["survivors"], 0);
    assert_eq!(answer["timed_out"], false);
    let row = answer["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "test-fixture")
        .unwrap()
        .clone();
    // 3 runs (each at least its shell), 1 query.
    assert!(row["stopped"].as_u64().unwrap() >= 4, "{row}");
    assert_eq!(row["survivors"], 0);
    let row = answer["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "bma-mcphost")
        .unwrap()
        .clone();
    // 3 servers, each its shell and its child, counted by the kernel.
    assert!(row["stopped"].as_u64().unwrap() >= 3, "{row}");
    assert_eq!(row["survivors"], 0);
    let names: Vec<&str> = answer["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["name"].as_str())
        .collect();
    for name in [
        "requests",
        "bma-control",
        "bma-handles",
        "bma-mcphost",
        "bma-proc",
    ] {
        assert!(names.contains(&name), "{name} not told: {names:?}");
    }
    // The reason is never echoed: it is free text.
    assert!(!answer.to_string().contains("panic button"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn runs_are_answered_per_item_and_another_orgs_run_is_untouched() {
    support::stdio::configure();
    let world = World::new();
    world.seed("acme", ORG_A, Vec::new(), None);
    world.seed("bravo", ORG_B, Vec::new(), None);
    let (acme, bravo) = (world.open("acme"), world.open("bravo"));
    let mut cleanup = Cleanup::default();
    let sessions = busy(&world, &acme, &mut cleanup).await;
    let spawner = spawner();
    let theirs = spawner
        .spawn("run-z", sh(world.dir.path(), "run-z", STUBBORN))
        .unwrap();
    cleanup.session(theirs.pid());
    let their_session = fixture::of(&bravo.dirs.state).start_run("run-z", None, P1, theirs);

    let answer = kill(&acme, json!({ "runs": ["run-a", "never-was", "run-z"] })).await;
    let items = answer["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    assert_eq!(items[0]["status"], "ok");
    assert!(
        items[0]["stopped"].as_u64().unwrap() >= 2,
        "parent and delegate: {answer}"
    );
    // An unknown run and another org's run: nothing stopped, the very same shape.
    for item in &items[1..] {
        assert_eq!(item["status"], "ok");
        assert_eq!(item["stopped"], 0);
        assert_eq!(item["survivors"], 0);
        let keys = |v: &Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
        assert_eq!(keys(item), keys(&items[1]));
    }
    assert_eq!(answer["done"], true);
    assert_eq!(alive(&sessions[..2]), 0, "run-a or its delegate survived");
    assert!(!in_session(sessions[2]).is_empty(), "run-b was not named");
    assert!(
        !in_session(their_session).is_empty(),
        "another org's run was stopped"
    );

    let answer = kill(&acme, json!({ "scope": { "project": P2 } })).await;
    assert_eq!(answer["done"], true);
    assert!(
        until(Duration::from_secs(1), || in_session(sessions[2])
            .is_empty())
        .await
    );
    assert!(
        sessions[3..].iter().all(|s| !in_session(*s).is_empty()),
        "a project kill stopped servers that served no call of it"
    );
    let _ = kill(&acme, json!({ "scope": "all" })).await;
    let _ = kill(&bravo, json!({ "scope": "all" })).await;
    assert_eq!(alive(&sessions) + alive(&[their_session]), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_canary_is_gone_from_process_memory_after_the_kill() {
    let world = World::new();
    world.seed("acme", ORG_A, Vec::new(), None);
    let ctx = world.open("acme");
    let (secret, needle) = support::memory::canary();
    *fixture::of(&ctx.dirs.state).cache.lock().unwrap() = Some(secret);
    assert!(
        support::memory::found(&needle),
        "the scan does not see the cached canary"
    );
    let answer = kill(&ctx, json!({ "scope": "all" })).await;
    assert_eq!(answer["done"], true);
    for counter in bma_control::counters::COUNTERS {
        assert!(answer[counter].is_u64(), "{counter} missing: {answer}");
    }
    assert!(
        !support::memory::found(&needle),
        "the canary is still in this process's memory"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kill_that_cannot_finish_in_time_answers_not_done() {
    let world = World::new();
    world.seed("acme", ORG_A, Vec::new(), None);
    let ctx = world.open("acme");
    fixture::of(&ctx.dirs.state)
        .hang
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let started = Instant::now();
    let answer = kill(&ctx, json!({ "scope": "all" })).await;
    assert!(started.elapsed() < Duration::from_secs(6));
    assert_eq!(answer["done"], false, "{answer}");
    assert_eq!(answer["timed_out"], true);
    let answer = kill(&ctx, json!({ "runs": ["run-a"] })).await;
    assert_eq!(answer["items"][0]["status"], "failed");
    assert_eq!(answer["items"][0]["code"], "X_HELPER_TIMEOUT");
    assert_eq!(answer["done"], false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kill_racing_new_requests_leaves_none_running_and_refuses_the_rest() {
    let world = World::new();
    world.seed("acme", ORG_A, Vec::new(), None);
    let ctx = world.open("acme");
    let send = |t: &'static str| {
        let ctx = Arc::clone(&ctx);
        tokio::spawn(async move { handle(&ctx, frame(t, json!({})), Cancel::never()).await })
    };
    let mut early: Vec<_> = (0..20).map(|_| send("run.start")).collect();
    early.push(send("run.log"));
    assert!(until(Duration::from_secs(5), || ctx.in_flight() == 21).await);
    let racing: Vec<_> = (0..20)
        .map(|n| send(if n % 2 == 0 { "run.start" } else { "run.log" }))
        .collect();
    let answer = kill(&ctx, json!({ "scope": "all", "pause": "pause-race" })).await;
    assert_eq!(answer["done"], true, "{answer}");
    assert_eq!(
        ctx.in_flight(),
        0,
        "a request is still running after the kill answered"
    );
    for task in early.into_iter().chain(racing) {
        let reply = tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
        let fine = reply["body"]["cancelled"] == true
            || matches!(
                support::code(&reply),
                Some("X_HELPER_PAUSED" | "X_HELPER_BUSY")
            );
        assert!(fine, "{reply}");
    }
    // Paused: nothing new starts.
    let late = handle(&ctx, frame("run.start", json!({})), Cancel::never()).await;
    assert_eq!(support::code(&late), Some("X_HELPER_PAUSED"));
    assert_eq!(ctx.paused().as_deref(), Some("pause-race"));
}
