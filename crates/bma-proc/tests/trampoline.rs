//! The trampoline as the run's parent: another process of the user cannot trace or rewrite it,
//! a trampoline ended by anything but the helper always leaves the run lost, and a spawn that
//! fails after the trampoline started leaves nothing running. It enters the rules of a run before
//! it starts the program, and starts nothing where they cannot hold.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

mod support;

use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;

use bma_proc::trampoline::NOT_HELD;
use bma_proc::{Exit, Records, Sandbox, StopMode};
use bma_sandbox::Reach;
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

const KEY: &str = "MADE-UP-KEY-7f3a";

/// Has a run read the key of a made-up home into `name/read`, under the rules or without them.
async fn reads_the_key(dir: &Path, name: &str, held: bool) -> Exit {
    let home = dir.join("home");
    let script = format!("cat {}/.ssh/id > read 2>&1; true", home.display());
    let mut spec = sh(dir, name, &script);
    if held {
        spec.sandbox = Sandbox::Keys(Box::new(Reach {
            home,
            own: vec![dir.join(name)],
            ..Reach::default()
        }));
    }
    let mut cleanup = Cleanup::default();
    let child = spawner().spawn(name, spec).unwrap();
    cleanup.session(child.pid());
    child.wait().await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_program_starts_under_the_rules_it_was_given_or_not_at_all() {
    let dir = scratch();
    let dir = dir.path().canonicalize().unwrap();
    let key = dir.join("home/.ssh/id");
    std::fs::create_dir_all(key.parent().unwrap()).unwrap();
    std::fs::write(&key, KEY).unwrap();
    let read = |name: &str| std::fs::read_to_string(dir.join(name).join("read"));
    assert_eq!(reads_the_key(&dir, "free", false).await.code, Some(0));
    assert_eq!(read("free").unwrap(), KEY);
    assert_eq!(reads_the_key(&dir, "held", true).await.code, Some(0));
    let said = read("held").unwrap();
    assert!(said.contains("Permission denied"), "{said}");
    // No rule holds a key with a second name: nothing is started.
    std::fs::hard_link(&key, dir.join("copy")).unwrap();
    let refused = reads_the_key(&dir, "refused", true).await;
    assert_eq!(refused.code, Some(NOT_HELD));
    assert!(read("refused").is_err(), "the program ran");
}
