//! The stop ladder against children that do not want to stop. Processes are counted from
//! `/proc` by session (and by recorded pid for one that left it), never from the crate.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

mod support;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use bma_proc::{Ladder, StopMode};
use support::{Cleanup, in_session, pid_in, running, scratch, sh, spawner, until};

#[tokio::test(flavor = "multi_thread")]
async fn a_child_that_ignores_interrupt_and_terminate_is_gone_with_its_children() {
    let dir = scratch();
    let mut cleanup = Cleanup::default();
    let child = spawner()
        .spawn(
            "stubborn",
            sh(
                dir.path(),
                "w",
                "trap '' INT TERM; sleep 600 & sleep 600 & echo ready; wait; wait",
            ),
        )
        .unwrap();
    cleanup.session(child.pid());
    let mut lines = child.lines().unwrap();
    lines.next().await.unwrap();
    assert!(
        until(Duration::from_secs(5), || in_session(child.pid()).len()
            == 4)
        .await
    );

    let began = Instant::now();
    let stopped = child.stop(StopMode::Graceful).await;
    assert!(began.elapsed() < Ladder::default().bound());
    assert!(
        in_session(child.pid()).is_empty(),
        "{:?}",
        in_session(child.pid())
    );
    assert_eq!(stopped.survivors, 0);
    assert!(stopped.stopped >= 3, "{stopped:?}");
    let exit = child.wait().await;
    assert_eq!(exit.signal, Some(9));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_child_that_honours_interrupt_stops_at_the_first_step() {
    let dir = scratch();
    let mut cleanup = Cleanup::default();
    let child = spawner()
        .with_ladder(Ladder {
            interrupt: Duration::from_secs(20),
            terminate: Duration::from_secs(20),
            kill: Duration::from_secs(2),
            last: Duration::from_secs(3),
        })
        .spawn("polite", sh(dir.path(), "w", "echo ready; exec sleep 600"))
        .unwrap();
    cleanup.session(child.pid());
    child.lines().unwrap().next().await.unwrap();
    let began = Instant::now();
    let stopped = child.stop(StopMode::Graceful).await;
    assert!(began.elapsed() < Duration::from_secs(10));
    assert_eq!(stopped.survivors, 0);
    assert_eq!(child.wait().await.signal, Some(2));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_grandchild_that_double_forks_and_leaves_the_session_is_still_stopped() {
    let dir = scratch();
    let file = dir.path().join("escapee.pid");
    let mut cleanup = Cleanup::default();
    let script = format!(
        "( setsid sh -c 'trap \"\" INT TERM HUP; echo $$ > {}; exec sleep 600' & ) ; trap '' INT TERM; sleep 600",
        file.display()
    );
    let child = spawner()
        .spawn("escape", sh(dir.path(), "w", &script))
        .unwrap();
    cleanup.session(child.pid());
    let escapee = pid_in(&file).await;
    cleanup.pid(escapee);
    assert!(
        until(Duration::from_secs(5), || {
            support::stat(escapee).is_some_and(|(_, _, sid, ..)| sid == escapee)
        })
        .await
    );
    assert!(running(escapee));
    assert!(
        !in_session(child.pid()).contains(&escapee),
        "it left the session"
    );

    let stopped = child.stop(StopMode::Graceful).await;
    assert!(
        until(Duration::from_secs(2), || !running(escapee)).await,
        "the escapee survived"
    );
    assert!(in_session(child.pid()).is_empty());
    assert_eq!(stopped.survivors, 0, "{stopped:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fork_bomb_is_bounded_by_the_kill() {
    let dir = scratch();
    let mut cleanup = Cleanup::default();
    // It forks for minutes, so the kill meets it still forking however late it comes. At most 400
    // sleepers stay; after them each child ends at once and is reaped, so the test cannot use up
    // the process limit of whoever runs it. The gentle signals are ignored.
    let script = "trap '' INT TERM; i=0; while [ $i -lt 200000 ]; do i=$((i+1)); \
                  if [ $i -le 400 ]; then sleep 600 & else : & wait $!; fi; done";
    let child = spawner()
        .spawn("bomb", sh(dir.path(), "w", script))
        .unwrap();
    cleanup.session(child.pid());
    assert!(
        until(Duration::from_secs(5), || in_session(child.pid()).len()
            > 50)
        .await
    );
    assert!(running(child.pid()), "it stopped forking by itself");
    let stopped = child.stop(StopMode::Kill).await;
    assert!(in_session(child.pid()).is_empty());
    assert_eq!(stopped.survivors, 0, "{stopped:?}");
    assert!(stopped.stopped > 50, "{stopped:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn dropping_a_live_child_kills_its_run() {
    let dir = scratch();
    let mut cleanup = Cleanup::default();
    let child = spawner()
        .spawn(
            "dropped",
            sh(dir.path(), "w", "trap '' INT TERM; sleep 600 & sleep 600"),
        )
        .unwrap();
    let session = child.pid();
    cleanup.session(session);
    assert!(until(Duration::from_secs(5), || in_session(session).len() >= 2).await);
    drop(child);
    assert!(until(Duration::from_secs(5), || in_session(session).is_empty()).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_meter_counts_wall_and_cpu_time() {
    let dir = scratch();
    let child = spawner()
        .spawn(
            "meter",
            sh(
                dir.path(),
                "w",
                "i=0; while [ $i -lt 200000 ]; do i=$((i+1)); done",
            ),
        )
        .unwrap();
    let exit = child.wait().await;
    assert_eq!(exit.code, Some(0));
    assert!(exit.cpu > Duration::ZERO, "{exit:?}");
    assert!(exit.wall >= exit.cpu / 2, "{exit:?}");
    assert_eq!(child.cpu_time(), exit.cpu);
    assert_eq!(child.wall_time(), exit.wall);
}

/// A process of the run that made itself not dumpable (its `/proc/<pid>` entries turn
/// root-owned, as a setuid one's do) is still counted and stopped. The table keeping other
/// users' processes at all is `procfs::tests::this_process_is_in_the_table` (pid 1).
#[tokio::test(flavor = "multi_thread")]
async fn a_member_the_helper_cannot_read_the_owner_of_is_still_stopped() {
    let Ok(python) = bma_proc::probe::find("python3", &[PathBuf::from("/usr/bin")]) else {
        eprintln!("skipped: no python3 to call prctl with");
        return;
    };
    let dir = scratch();
    let mut cleanup = Cleanup::default();
    let file = dir.path().join("hidden.pid");
    let code = format!(
        "import ctypes, os, time\nctypes.CDLL(None).prctl(4, 0, 0, 0, 0)\nopen({:?}, 'w').write(str(os.getpid()))\ntime.sleep(600)",
        file.display().to_string()
    );
    let script = format!("{} -c \"$0\" & wait", python.path().display());
    let mut spec = sh(dir.path(), "w", &script);
    spec.args.push(code.into());
    let child = spawner().spawn("hidden", spec).unwrap();
    cleanup.session(child.pid());
    let hidden = pid_in(&file).await;
    cleanup.pid(hidden);
    // Not dumpable: root owns its `/proc` files (the directory too, on some kernels).
    let owner = std::os::unix::fs::MetadataExt::uid(
        &std::fs::metadata(format!("/proc/{hidden}/status")).unwrap(),
    );
    assert_eq!(owner, 0, "the prctl took effect");
    assert_eq!(
        child.alive().survivors,
        3,
        "the trampoline, the shell and the hidden process"
    );
    let stopped = child.stop(StopMode::Kill).await;
    assert_eq!(stopped.survivors, 0, "{stopped:?}");
    assert!(!running(hidden));
}
