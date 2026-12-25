//! What a trampoline starts while its run is being ended.

use std::process::{Child, Command, Stdio};

use super::*;
use crate::group::Member;

/// Leads a session of its own and starts one program, as a trampoline does.
fn trampoline(script: &str) -> (Child, i32, Mutex<Tracker>) {
    let mut command = Command::new("setsid");
    command.args(["sh", "-c", script]).stdin(Stdio::null());
    let leader = command.spawn().unwrap();
    let pid = i32::try_from(leader.id()).unwrap();
    let start = crate::procfs::stat(pid).unwrap().start;
    let tracker = Tracker::new(pid, start, Some(Member { pid, start }), &[]);
    (leader, pid, Mutex::new(tracker))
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

/// The program starts sooner or later than the look for it. Each round is ended a little later.
#[test]
fn no_program_is_left_whenever_its_trampoline_starts_it() {
    for round in 0..120 {
        let (mut leader, pid, tracker) = trampoline("sleep 600 & wait");
        std::thread::sleep(Duration::from_micros(100) * round);
        end(pid, &tracker);
        let left = left(pid);
        leader.wait().unwrap();
        assert!(
            left.is_empty(),
            "round {round}: {left:?} runs with no handle"
        );
    }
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
    end(pid, &tracker);
    leader.wait().unwrap();
    assert!(left(pid).is_empty());
}
