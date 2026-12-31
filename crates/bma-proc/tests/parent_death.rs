//! The helper is killed: what it started ends with it, under rules and without, though the program
//! takes no notice of signals or of its closed pipes and part of it left the session.
//!
//! The helper here is this test again, in a process of its own that can be killed.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

mod support;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use bma_proc::Sandbox;
use bma_sandbox::{Mode, Reach};
use support::{Cleanup, pid_in, running, scratch, sh, spawner, until};

/// Set for the process that plays the helper: the folder it works in.
const HELPER_IN: &str = "BMA_TEST_HELPER_IN";
/// Set beside it: the mode of its run, or nothing for a run under no rules.
const MODE: &str = "BMA_TEST_MODE";

/// What the run leaves: its own number, that of a child, and that of one in a session of its own.
const PIDS: [&str; 3] = ["program", "child", "escapee"];

/// Starts one run in `dir` and waits to be killed.
async fn play_the_helper(dir: &Path) {
    let script = "trap '' HUP INT TERM PIPE; sleep 600 & echo $! > child; \
                  setsid sh -c 'echo $$ > escapee; exec sleep 600' & \
                  echo $$ > program; while :; do sleep 600; done";
    let mut spec = sh(dir, "w", script);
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

#[tokio::test(flavor = "multi_thread")]
async fn nothing_of_a_run_is_left_when_the_helper_is_killed() {
    if let Some(dir) = std::env::var_os(HELPER_IN) {
        return play_the_helper(&PathBuf::from(dir)).await;
    }
    for mode in ["", "none", "fs", "fs_nonet"] {
        let dir = scratch();
        let at = dir.path().canonicalize().unwrap();
        std::fs::create_dir(at.join("home")).unwrap();
        let mut helper = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "nothing_of_a_run_is_left_when_the_helper_is_killed",
            ])
            .env(HELPER_IN, &at)
            .env(MODE, mode)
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
        // The trampoline leads the session of all but the one that left it.
        cleanup.session(run.last().unwrap().1);
        helper.kill().unwrap();
        helper.wait().unwrap();
        for (name, pid) in run {
            let gone = until(Duration::from_secs(5), || !running(pid)).await;
            assert!(gone, "{mode:?}: {name} outlived the helper");
        }
    }
}
