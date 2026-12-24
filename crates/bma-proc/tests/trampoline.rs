//! The trampoline as the run's parent: another process of the user cannot trace or rewrite it,
//! a trampoline ended by anything but the helper always leaves the run lost, and a spawn that
//! fails after the trampoline started leaves nothing running.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

mod support;

use std::os::unix::fs::MetadataExt;
use std::time::Duration;

use bma_proc::{Records, StopMode};
use support::{Cleanup, pid_in, running, scratch, sh, spawner, until};

fn status_owner(pid: i32) -> u32 {
    std::fs::metadata(format!("/proc/{pid}/status"))
        .unwrap()
        .uid()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_trampoline_is_not_dumpable_and_its_program_is() {
    let dir = scratch();
    let mut cleanup = Cleanup::default();
    let child = spawner()
        .spawn("dumpable", sh(dir.path(), "w", "exec sleep 600"))
        .unwrap();
    cleanup.session(child.pid());
    let program = support::program_pid(child.pid()).await;
    let me = rustix::process::getuid().as_raw();
    assert_eq!(
        status_owner(child.pid()),
        0,
        "no process of the user can trace it"
    );
    assert_eq!(
        status_owner(program),
        me,
        "the program is an ordinary process"
    );
    assert_eq!(child.stop(StopMode::Kill).await.survivors, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_trampoline_killed_with_nothing_hidden_is_still_lost() {
    assert!(bma_proc::adopt_orphans());
    let dir = scratch();
    let file = dir.path().join("program.pid");
    let mut cleanup = Cleanup::default();
    let script = format!(
        "echo $$ > {}; kill -9 $PPID; exec sleep 600",
        file.display()
    );
    let child = spawner()
        .spawn("killed", sh(dir.path(), "w", &script))
        .unwrap();
    cleanup.session(child.pid());
    let program = pid_in(&file).await;
    cleanup.pid(program);
    assert_eq!(child.wait().await.signal, Some(9));
    let stopped = child.stop(StopMode::Kill).await;
    assert!(
        stopped.survivors >= 1,
        "a trampoline it did not end: {stopped:?}"
    );
    assert!(
        until(Duration::from_secs(5), || !running(program)).await,
        "what it could attribute was still stopped"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_spawn_that_fails_after_the_trampoline_started_leaves_nothing_running() {
    let dir = scratch();
    let file = dir.path().join("in-the-way");
    std::fs::write(&file, b"a file where the records directory should be").unwrap();
    let marker = dir.path().join("started.pid");
    let script = format!("echo $$ > {}; exec sleep 600", marker.display());
    let refused = spawner()
        .with_records(Records::new(&file.join("runs")))
        .spawn("orphaned", sh(dir.path(), "w", &script));
    assert!(refused.is_err());
    // If the program got to start, it is gone again; nothing of it is left. One stopped between
    // opening the marker and writing it left it empty: the scan below looks for that one too.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let started = std::fs::read_to_string(&marker).unwrap_or_default();
    if !started.is_empty() {
        let pid: i32 = started.trim().parse().unwrap();
        assert!(
            until(Duration::from_secs(5), || !running(pid)).await,
            "the program runs with no handle"
        );
    }
    let work = std::fs::canonicalize(dir.path().join("w")).unwrap();
    let left: Vec<i32> = std::fs::read_dir("/proc")
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse::<i32>().ok())
        .filter(|pid| running(*pid))
        .filter(|pid| std::fs::read_link(format!("/proc/{pid}/cwd")).is_ok_and(|cwd| cwd == work))
        .collect();
    assert!(left.is_empty(), "left running: {left:?}");
}
