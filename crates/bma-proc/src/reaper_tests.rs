//! What a trampoline starts while its run is being ended, by each way a run ends.

use std::process::{Child, Command, Stdio};
use std::sync::Arc;

use super::*;
use crate::group::Member;
use crate::stop::{Ladder, StopMode};

/// Starts twenty programs, and another one whenever one ends. Whoever ends the run meets a start that
/// is under way, and causes the next one with each program it kills.
const NEVER_DONE: &str = "for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do \
                          sleep 600 & done; while :; do wait -n; sleep 600 & done";

/// Leads a session of its own and starts programs, as a trampoline does.
fn trampoline(script: &str) -> (Child, i32, Arc<Mutex<Tracker>>) {
    let mut command = Command::new("setsid");
    command.args(["bash", "-c", script]);
    command.stdin(Stdio::null()).stderr(Stdio::null());
    let leader = command.spawn().unwrap();
    let pid = i32::try_from(leader.id()).unwrap();
    let start = crate::procfs::stat(pid).unwrap().start;
    let tracker = Tracker::new(pid, start, Some(Member { pid, start }), &[]);
    (leader, pid, Arc::new(Mutex::new(tracker)))
}

/// Who beside `leader`, which may still be dying, lives in its session: pid and name. Ended here, so
/// a red run leaves nothing behind.
fn left(leader: i32) -> Vec<(i32, Option<String>)> {
    let table = crate::procfs::table().into_iter();
    let others = table.filter(|stat| stat.session == leader && stat.pid != leader && !stat.dead);
    let left: Vec<_> = others
        .map(|stat| (stat.pid, crate::procfs::comm(stat.pid)))
        .collect();
    for (pid, _) in &left {
        if let Some(pid) = rustix::process::Pid::from_raw(*pid) {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
        }
    }
    left
}

/// Ends a run with `ends`, each round a little later. Nothing may be left.
fn nothing_left(ends: impl Fn(i32, &Arc<Mutex<Tracker>>)) {
    for round in 0..ROUNDS {
        let (mut leader, pid, tracker) = trampoline(NEVER_DONE);
        std::thread::sleep(STEP * round);
        ends(pid, &tracker);
        let left = left(pid);
        // `Abort` has reaped it already.
        let _ = leader.wait();
        assert!(
            left.is_empty(),
            "round {round}: {left:?} runs with no handle"
        );
    }
}

/// Together about as long as the stand-in needs until all its programs run.
const ROUNDS: u32 = 8;
const STEP: Duration = Duration::from_micros(1500);

#[test]
fn a_dropped_run_leaves_no_program() {
    nothing_left(|_, tracker| drop_run(tracker, None));
}

#[test]
fn a_start_that_fails_leaves_no_program() {
    nothing_left(|pid, tracker| {
        drop(Abort {
            pid,
            tracker: Some(Arc::clone(tracker)),
        });
    });
}

#[test]
fn a_stop_that_waits_for_nothing_leaves_no_program() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let ladder = Ladder {
        interrupt: Duration::ZERO,
        terminate: Duration::ZERO,
        kill: Duration::ZERO,
        last: GONE_WITHIN,
    };
    nothing_left(|_, tracker| {
        let stopped = runtime.block_on(crate::stop::stop(tracker, ladder, StopMode::Kill));
        assert_eq!(stopped.survivors, 0, "{stopped:?}");
    });
}

#[test]
fn a_stopped_trampoline_starts_nothing_and_a_running_one_may() {
    let (mut leader, pid, tracker) = trampoline("wait; sleep 600");
    assert!(!starts_nothing(pid));
    lock(&tracker).stop_leader();
    let until = Instant::now() + Duration::from_secs(5);
    while !starts_nothing(pid) && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(starts_nothing(pid));
    end(&tracker, GONE_WITHIN);
    leader.wait().unwrap();
    assert!(left(pid).is_empty());
}
