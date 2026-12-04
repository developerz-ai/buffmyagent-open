//! The membership rules over made-up process tables: a reused session id, the finished latch, a
//! recovered record, a lost run.

use super::*;
use crate::procfs::Stat;

fn stat(pid: i32, ppid: i32, session: i32, start: u64) -> Stat {
    Stat {
        pid,
        ppid,
        group: pid,
        session,
        dead: false,
        start,
        cpu_ticks: 0,
    }
}

fn pids(mut members: Vec<Member>) -> Vec<i32> {
    members.sort_by_key(|m| m.pid);
    members.into_iter().map(|m| m.pid).collect()
}

const LEADER: Member = Member {
    pid: 500,
    start: 100,
};

#[test]
fn descendants_and_the_session_are_members_and_others_are_not() {
    let mut tracker = Tracker::new(500, 100, Some(LEADER), &[]);
    let table = [
        stat(500, 1, 500, 100),
        stat(501, 500, 500, 110),
        // An escapee in its own session, still a descendant.
        stat(502, 500, 502, 120),
        stat(503, 502, 502, 130),
        // Another run, and an old process of a session with the same id.
        stat(600, 1, 600, 140),
        stat(700, 1, 500, 50),
    ];
    assert_eq!(pids(tracker.members_in(&table)), [500, 501, 502, 503]);
}

#[test]
fn a_session_id_reused_after_the_session_emptied_is_not_the_run() {
    let mut tracker = Tracker::new(500, 100, Some(LEADER), &[]);
    let escapee = stat(502, 500, 502, 120);
    tracker.members_in(&[stat(500, 1, 500, 100), escapee]);
    tracker.leader_reaped(false);
    // The escapee, re-parented away, is still followed; the session is empty.
    let alone = stat(502, 1, 502, 120);
    assert_eq!(pids(tracker.members_in(&[alone])), [502]);
    // A new session leader took pid 500 later: never the run's.
    let reused = [alone, stat(500, 1, 500, 900), stat(901, 500, 500, 901)];
    assert_eq!(pids(tracker.members_in(&reused)), [502]);
}

#[test]
fn the_run_is_finished_only_once_the_leader_was_reaped_and_nothing_is_left() {
    let mut tracker = Tracker::new(500, 100, Some(LEADER), &[]);
    // Before the reap, an empty scan latches nothing.
    assert!(tracker.members_in(&[]).is_empty());
    let late = [stat(501, 500, 500, 110)];
    assert_eq!(pids(tracker.members_in(&late)), [501]);
    tracker.leader_reaped(false);
    assert!(tracker.members_in(&[]).is_empty());
    // Latched: the same pid and start coming back is not looked at again.
    assert!(tracker.members_in(&late).is_empty());
}

#[test]
fn a_zombie_main_thread_with_live_threads_is_a_member() {
    let mut tracker = Tracker::new(500, 100, Some(LEADER), &[]);
    let line = "501 (py) Z 500 501 500 0 -1 0 0 0 0 0 0 0 0 0 20 0 2 0 110 0 0";
    let threads = crate::procfs::parse(line).unwrap();
    assert!(!threads.dead);
    assert_eq!(pids(tracker.members_in(&[threads])), [501]);
}

#[test]
fn a_recovered_record_without_its_leader_follows_only_what_it_recorded() {
    let mut tracker = Tracker::new(500, 100, None, &[(501, 110), (502, 120)]);
    let table = [
        stat(501, 1, 500, 110),
        // Reused: same pid, another start.
        stat(502, 1, 502, 999),
        // In the session id, never recorded: not matched without the leader.
        stat(503, 1, 500, 130),
    ];
    assert_eq!(pids(tracker.members_in(&table)), [501]);
}

#[test]
fn a_lost_run_always_reports_one_unknown_survivor() {
    let mut tracker = Tracker::new(500, 100, Some(LEADER), &[]);
    tracker.leader_reaped(true);
    assert!(tracker.members_in(&[]).is_empty());
    assert_eq!(tracker.unknown(), 1);
    assert!(!tracker.finished);
}

#[test]
fn once_the_leader_is_reaped_the_session_is_never_matched_again() {
    let mut tracker = Tracker::new(500, 100, Some(LEADER), &[]);
    // The program, left in the session when its trampoline died.
    let program = stat(501, 1, 500, 110);
    tracker.members_in(&[stat(500, 1, 500, 100), program]);
    tracker.leader_reaped(false);
    // A newcomer in session 500 (only possible once 500 is free): never the run's, even while
    // the recorded program still lives in that session.
    let table = [program, stat(900, 1, 500, 900), stat(901, 900, 500, 901)];
    assert_eq!(pids(tracker.members_in(&table)), [501]);
}

#[test]
fn a_member_is_counted_once_even_past_the_record_cap() {
    let mut tracker = Tracker::new(500, 100, Some(LEADER), &[]);
    let many = RECORDED_MAX + 1000;
    let mut table: Vec<Stat> = vec![stat(500, 1, 500, 100)];
    for n in 0..many {
        let pid = 1000 + i32::try_from(n).unwrap();
        table.push(stat(pid, 500, 500, 200));
    }
    for _ in 0..3 {
        tracker.members_in(&table);
    }
    assert_eq!(tracker.seen(), many + 1, "the leader and each member, once");
}
