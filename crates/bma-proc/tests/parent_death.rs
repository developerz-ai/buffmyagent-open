//! The helper is killed: what it started ends with it, under rules and without, though the program
//! takes no notice of signals or of its closed pipes and part of it left the session.
//!
//! The helper here is this test again, in a process of its own that can be killed.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

#[path = "../../bma-sandbox/tests/support/hidden.rs"]
mod hidden;
mod support;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use bma_proc::Sandbox;
use bma_sandbox::{Mode, Open, Reach};
use support::{Cleanup, pid_in, running, scratch, sh, spawner, until};

/// Set for the process that plays the helper: the folder it works in.
const HELPER_IN: &str = "BMA_TEST_HELPER_IN";
/// Set beside it: the mode of its run, or nothing for a run under no rules.
const MODE: &str = "BMA_TEST_MODE";
/// Set beside it: what the run does before anything else.
const FIRST: &str = "BMA_TEST_FIRST";

/// What the run leaves: its own number, that of a child, and that of one in a session of its own.
const PIDS: [&str; 3] = ["program", "child", "escapee"];

fn block_on(test: impl Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build();
    runtime.unwrap().block_on(test);
}

/// Starts one run in `dir` and waits to be killed.
async fn play_the_helper(dir: &Path) {
    let first = std::env::var(FIRST).unwrap();
    let script = format!(
        "echo $PPID > above; {first} trap '' HUP INT TERM PIPE; sleep 600 & echo $! > child; \
         setsid sh -c 'echo $$ > escapee; exec sleep 600' & \
         echo $$ > program; while :; do sleep 600; done"
    );
    let mut spec = sh(dir, "w", &script);
    let mode = std::env::var(MODE).unwrap();
    if !mode.is_empty() {
        spec.sandbox = Sandbox::Keys(Box::new(Reach {
            mode: Mode::from_name(&mode).unwrap(),
            home: dir.join("home"),
            own: vec![dir.join("w")],
            ..Reach::default()
        }));
    }
    let child = spawner().spawn("left", spec).unwrap();
    std::fs::write(dir.join("w/trampoline"), child.pid().to_string()).unwrap();
    child.wait().await;
}

/// The folder to play the helper in, in the process that does.
fn helper_in() -> Option<PathBuf> {
    std::env::var_os(HELPER_IN).map(PathBuf::from)
}

/// Kills the helper that `test` plays, once its run in `mode` did `first` and stands. Nothing of the
/// run may be left.
async fn killed(test: &str, mode: &str, first: &str) {
    let dir = scratch();
    let at = dir.path().canonicalize().unwrap();
    std::fs::create_dir(at.join("home")).unwrap();
    let mut helper = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test])
        .env(HELPER_IN, &at)
        .env(MODE, mode)
        .env(FIRST, first)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let mut cleanup = Cleanup::default();
    let mut run = Vec::new();
    for name in PIDS.into_iter().chain(["trampoline"]) {
        let pid = pid_in(&at.join("w").join(name)).await;
        cleanup.pid(pid);
        assert!(running(pid), "{mode:?}: {name} did not start");
        run.push((name, pid));
    }
    // The trampoline leads the session of all but the one that left it, and is what the program
    // finds above it.
    let trampoline = run.last().unwrap().1;
    cleanup.session(trampoline);
    assert_eq!(pid_in(&at.join("w/above")).await, trampoline, "{mode:?}");
    assert!(!at.join("w/signalled").exists(), "{mode:?}");
    helper.kill().unwrap();
    helper.wait().unwrap();
    for (name, pid) in run {
        let gone = until(Duration::from_secs(5), || !running(pid)).await;
        assert!(gone, "{mode:?}: {name} outlived the helper");
    }
}

#[test]
fn nothing_of_a_run_is_left_when_the_helper_is_killed() {
    if let Some(dir) = helper_in() {
        return block_on(play_the_helper(&dir));
    }
    block_on(async {
        for mode in ["", "none", "fs", "fs_nonet"] {
            let test = "nothing_of_a_run_is_left_when_the_helper_is_killed";
            killed(test, mode, "").await;
        }
    });
}

/// Before Linux 5.3 there are no pidfds. Runs start there all the same, and end with the helper.
#[test]
fn a_kernel_without_pidfds_starts_runs_and_ends_them_with_the_helper() {
    if let Some(dir) = helper_in() {
        let calls = vec![(libc::SYS_pidfd_open, Vec::new())];
        let play = move || block_on(play_the_helper(&dir));
        return hidden::answered(calls, libc::ENOSYS, play);
    }
    block_on(async {
        for mode in ["", "none", "fs"] {
            let test = "a_kernel_without_pidfds_starts_runs_and_ends_them_with_the_helper";
            killed(test, mode, "").await;
        }
    });
}

/// The trampoline is what ends the run, and the run is its child: it has its number.
#[test]
fn a_run_under_rules_cannot_signal_what_ends_it() {
    if let Some(dir) = helper_in() {
        return block_on(play_the_helper(&dir));
    }
    if bma_sandbox::here().map_or(true, |open| open.contains(&Open::Signals)) {
        eprintln!("skipped: before Linux 6.12 a program signals any other of the person's");
        return;
    }
    block_on(async {
        for mode in Mode::ALL {
            for signal in ["STOP", "KILL"] {
                let first = format!("kill -{signal} $PPID && echo done > signalled;");
                let test = "a_run_under_rules_cannot_signal_what_ends_it";
                killed(test, mode.name(), &first).await;
            }
        }
    });
}
