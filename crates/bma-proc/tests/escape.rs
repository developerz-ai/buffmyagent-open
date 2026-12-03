//! A grandchild that leaves the session and whose leader exits first: the helper is the child
//! subreaper, so the escapee is re-parented to it, claimed by the run whose leader just exited,
//! stopped with that run and reaped (no zombie left). The tests take turns: two runs of one
//! helper whose leaders exit at the same instant may claim each other's escapees (the residual
//! `adopt` states), and each test counts its own.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

mod support;

use std::time::Duration;

use bma_proc::StopMode;
use support::{Cleanup, pid_in, running, scratch, sh, spawner, until};

static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test(flavor = "multi_thread")]
async fn an_escapee_of_a_leader_that_exited_first_is_stopped_and_reaped() {
    let _turn = TURN.lock().await;
    assert!(bma_proc::adopt_orphans(), "this process is the subreaper");
    let dir = scratch();
    let file = dir.path().join("escapee.pid");
    let mut cleanup = Cleanup::default();
    let script = format!(
        "setsid sh -c 'trap \"\" INT TERM HUP; echo $$ > {}; exec sleep 600' & exit 0",
        file.display()
    );
    let child = spawner()
        .spawn("leaves", sh(dir.path(), "w", &script))
        .unwrap();
    cleanup.session(child.pid());
    let escapee = pid_in(&file).await;
    cleanup.pid(escapee);
    assert_eq!(child.wait().await.code, Some(0), "the leader exited first");
    let me = std::process::id() as i32;
    assert!(
        until(Duration::from_secs(5), || {
            support::stat(escapee).is_some_and(|(_, ppid, ..)| ppid == me)
        })
        .await,
        "re-parented to this process, not to init"
    );
    assert_eq!(child.alive().survivors, 1, "the run still has a process");

    let stopped = child.stop(StopMode::Graceful).await;
    assert_eq!(stopped.survivors, 0, "{stopped:?}");
    assert!(stopped.stopped >= 2, "{stopped:?}");
    assert!(!running(escapee));
    assert!(
        until(Duration::from_secs(5), || support::stat(escapee).is_none()).await,
        "the escapee was reaped, not left a zombie"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_reviewers_case_setsid_sleep_then_exit_is_never_missed() {
    let _turn = TURN.lock().await;
    assert!(bma_proc::adopt_orphans());
    let dir = scratch();
    let mut cleanup = Cleanup::default();
    let child = spawner()
        .spawn("bare", sh(dir.path(), "w", "setsid sleep 600 & exit 0"))
        .unwrap();
    cleanup.session(child.pid());
    child.wait().await;
    // Whatever the race between `setsid` and the leader's exit, the sleeper is the run's.
    let alive = child.alive();
    let stopped = child.stop(StopMode::Kill).await;
    assert_eq!(stopped.survivors, 0, "{stopped:?}");
    assert!(alive.survivors >= 1, "the sleeper was missed: {alive:?}");
}
