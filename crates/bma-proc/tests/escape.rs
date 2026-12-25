//! Processes that try to leave their run. The trampoline is each run's subreaper parent for the
//! run's whole life, so an escapee stays a descendant of its own run's trampoline: runs never
//! see each other's processes. These tests run in parallel on purpose.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

mod support;

use std::path::PathBuf;
use std::time::Duration;

use bma_proc::{Child, StopMode};
use support::{Cleanup, pid_in, running, scratch, sh, spawner, until};

/// A run of `sh` that starts a `setsid` escapee (its pid written to `file`), then `rest`.
fn escaping(dir: &std::path::Path, name: &str, file: &std::path::Path, rest: &str) -> Child {
    let script = format!(
        "setsid sh -c 'trap \"\" INT TERM HUP; echo $$ > {}; exec sleep 600' & {rest}",
        file.display()
    );
    spawner().spawn(name, sh(dir, name, &script)).unwrap()
}

fn ppid(pid: i32) -> Option<i32> {
    support::stat(pid).map(|(_, ppid, ..)| ppid)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_escapee_of_a_program_that_exited_first_stays_in_its_run() {
    let dir = scratch();
    let file = dir.path().join("escapee.pid");
    let mut cleanup = Cleanup::default();
    let child = escaping(dir.path(), "leaves", &file, "exit 3");
    cleanup.session(child.pid());
    let escapee = pid_in(&file).await;
    cleanup.pid(escapee);
    assert!(
        until(Duration::from_secs(5), || !child.program_running()).await,
        "the program exited"
    );
    assert!(
        child.exited().is_none(),
        "the run lives while the escapee does"
    );
    assert!(
        until(Duration::from_secs(5), || ppid(escapee)
            == Some(child.pid()))
        .await,
        "re-parented to its own trampoline"
    );
    assert_eq!(child.alive().survivors, 2, "the trampoline and the escapee");

    let stopped = child.stop(StopMode::Graceful).await;
    assert_eq!(stopped.survivors, 0, "{stopped:?}");
    assert!(stopped.stopped >= 2, "{stopped:?}");
    assert!(
        until(Duration::from_secs(5), || support::stat(escapee).is_none()).await,
        "reaped by the trampoline, not left a zombie"
    );
    assert_eq!(child.wait().await.code, Some(3), "the program's own status");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_reviewers_case_setsid_sleep_then_exit_is_never_missed() {
    let dir = scratch();
    let mut cleanup = Cleanup::default();
    let child = spawner()
        .spawn("bare", sh(dir.path(), "w", "setsid sleep 600 & exit 0"))
        .unwrap();
    cleanup.session(child.pid());
    assert!(until(Duration::from_secs(5), || !child.program_running()).await);
    let alive = child.alive();
    assert!(alive.survivors >= 2, "the sleeper was missed: {alive:?}");
    let stopped = child.stop(StopMode::Kill).await;
    assert_eq!(stopped.survivors, 0, "{stopped:?}");
    assert_eq!(child.wait().await.code, Some(0));
}

#[tokio::test(flavor = "multi_thread")]
async fn two_runs_stopped_at_once_each_stop_only_their_own() {
    let dir = scratch();
    let mut cleanup = Cleanup::default();
    let mut runs = Vec::new();
    for name in ["run-a", "run-b", "run-c"] {
        let file = dir.path().join(format!("{name}.pid"));
        let child = escaping(dir.path(), name, &file, "exec sleep 600");
        cleanup.session(child.pid());
        let escapee = pid_in(&file).await;
        cleanup.pid(escapee);
        runs.push((child, escapee));
    }
    let (c, rest) = runs.split_last().unwrap();
    let (a, b) = (&rest[0], &rest[1]);
    let (one, two) = tokio::join!(a.0.stop(StopMode::Kill), b.0.stop(StopMode::Kill));
    for (stopped, (_, escapee)) in [(one, a), (two, b)] {
        assert_eq!(stopped.survivors, 0, "{stopped:?}");
        assert!(
            stopped.stopped >= 3,
            "trampoline, program, escapee: {stopped:?}"
        );
        assert!(!running(*escapee));
    }
    assert!(running(c.1), "another run's escapee was touched");
    assert!(running(c.0.pid()));
    assert_eq!(c.0.alive().survivors, 3);
    assert_eq!(c.0.stop(StopMode::Kill).await.survivors, 0);
}

/// A process whose main thread exited while another thread runs shows as a zombie: it is
/// still alive, counted and stopped.
#[tokio::test(flavor = "multi_thread")]
async fn a_process_whose_main_thread_exited_is_still_stopped() {
    let Ok(python) = bma_proc::probe::find("python3", &[PathBuf::from("/usr/bin")]) else {
        eprintln!("skipped: no python3");
        return;
    };
    let dir = scratch();
    let mut cleanup = Cleanup::default();
    let file = dir.path().join("threads.pid");
    let code = format!(
        "import ctypes, os, threading, time\n\
         open({:?}, 'w').write(str(os.getpid()))\n\
         threading.Thread(target=time.sleep, args=(600,)).start()\n\
         ctypes.CDLL(None).pthread_exit(None)",
        file.display().to_string()
    );
    let mut spec = sh(dir.path(), "w", "true");
    spec.program = python;
    spec.args = vec!["-c".into(), code.into()];
    let child = spawner().spawn("threads", spec).unwrap();
    cleanup.session(child.pid());
    let pid = pid_in(&file).await;
    cleanup.pid(pid);
    assert!(
        until(Duration::from_secs(5), || support::stat(pid)
            .is_some_and(|(.., state, _)| state == 'Z'))
        .await,
        "the main thread exited"
    );
    assert!(child.program_running(), "the process still runs a thread");
    assert_eq!(child.alive().survivors, 2, "the trampoline and the process");
    let stopped = child.stop(StopMode::Kill).await;
    assert_eq!(stopped.survivors, 0, "{stopped:?}");
    assert!(until(Duration::from_secs(5), || support::stat(pid).is_none()).await);
}

/// The program kills its own trampoline: what the run can still attribute is stopped, and an
/// escapee it never saw makes the run report a survivor rather than done.
#[tokio::test(flavor = "multi_thread")]
async fn a_trampoline_killed_by_its_child_never_reports_done() {
    assert!(
        bma_proc::adopt_orphans(),
        "this process is the backstop subreaper"
    );
    let dir = scratch();
    let file = dir.path().join("hidden.pid");
    let mut cleanup = Cleanup::default();
    // A double fork: the escapee's parent exits, so it is the trampoline's own child when the
    // program kills the trampoline.
    let script = format!(
        "( setsid sh -c 'trap \"\" INT TERM HUP; echo $$ > {f}; exec sleep 600' & ); \
         while [ ! -s {f} ]; do sleep 0.05; done; sleep 0.2; kill -9 $PPID; exec sleep 600",
        f = file.display()
    );
    let child = spawner()
        .spawn("hostile", sh(dir.path(), "hostile", &script))
        .unwrap();
    cleanup.session(child.pid());
    let escapee = pid_in(&file).await;
    cleanup.pid(escapee);
    let exit = child.wait().await;
    assert_eq!(exit.signal, Some(9), "the trampoline itself was killed");
    let stopped = child.stop(StopMode::Kill).await;
    assert!(stopped.survivors >= 1, "unknown descendants: {stopped:?}");
    assert!(
        running(escapee),
        "a process it cannot attribute is never signalled"
    );
}

/// The program detaches a process and ends. The run is dropped before the trampoline started it, or
/// while it does that, or after.
#[tokio::test(flavor = "multi_thread")]
async fn a_run_dropped_at_any_moment_leaves_no_escapee() {
    for round in 0..30 {
        let dir = scratch();
        let script = "setsid sleep 600 & exit";
        let child = spawner()
            .spawn("dropped", sh(dir.path(), "w", script))
            .unwrap();
        let work = std::fs::canonicalize(dir.path().join("w")).unwrap();
        tokio::time::sleep(Duration::from_micros(300) * round).await;
        let trampoline = child.pid();
        drop(child);
        // Before the trampoline is gone, nobody there may only mean that it has not started yet.
        let gone = || !running(trampoline) && left_in(&work).is_empty();
        let ended = until(Duration::from_secs(10), gone).await;
        let left = left_in(&work);
        for pid in left
            .iter()
            .filter_map(|pid| rustix::process::Pid::from_raw(*pid))
        {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
        }
        assert!(ended, "round {round}: left running: {left:?}");
    }
}

/// Who works in `work`: every process of the run does, in whatever session.
fn left_in(work: &std::path::Path) -> Vec<i32> {
    let all = std::fs::read_dir("/proc").unwrap().flatten();
    let pids = all.filter_map(|entry| entry.file_name().to_str()?.parse::<i32>().ok());
    let here =
        |pid: &i32| std::fs::read_link(format!("/proc/{pid}/cwd")).is_ok_and(|at| at == work);
    pids.filter(|pid| running(*pid) && here(pid)).collect()
}
