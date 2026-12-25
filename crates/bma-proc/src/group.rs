//! A run's processes, as the kernel sees them, and the signals that reach them.
//!
//! The run's leader is its trampoline ([`crate::trampoline`]): it leads the run's session and is
//! the child subreaper of everything below it, so every process of the run, an escapee that
//! called `setsid()` included, is its descendant for the run's whole life. [`Tracker::members`]
//! reads `/proc` every time, every process of every user (one the helper cannot signal still
//! counts):
//!
//! 1. the leader, and every process of its session that started no earlier than it, while the
//!    leader lives: once it is reaped its pid, the session id, may be reused, so the session is
//!    never matched again (the scan made while it was a zombie recorded every member),
//! 2. every process recorded before, alive with the same start time,
//! 3. every descendant of those, by parent id, to a fixed point.
//!
//! A process whose main thread exited while another thread runs shows as a zombie with more than
//! one thread: it is alive ([`crate::procfs`]). Once the leader was reaped and a scan finds no
//! member, the run is finished for good.
//!
//! A trampoline ended by anything but the helper leaves its children to the helper (the backstop
//! subreaper, [`crate::adopt`]) or to `init`. The run then follows what it recorded, by pid and
//! start time, and their descendants; and it is `lost` for good: every count reports one
//! survivor more, never a silent done, since what it never saw may still run.
//!
//! A kill freezes (`SIGSTOP`) every member but the leader, again and again until a pass finds
//! nothing new (a stopped process cannot fork), then sends `SIGKILL` to them. The leader keeps
//! reaping and exits by itself once they are gone; only a last `SIGKILL` reaches it.
//!
//! Before that last one the leader is stopped too. It could otherwise start its program after the
//! last look, and once it is dead nothing holds the run together: a process that then loses its
//! parent and leaves the session is found by nobody.
//!
//! Other Unix systems have no `/proc`: the group is signalled with `kill(-pgid)` and a survivor
//! is counted when the group still answers (owner-blocked: macOS).

use std::collections::HashMap;
#[cfg(target_os = "linux")]
use std::collections::HashSet;

use crate::signal::send;
pub(crate) use crate::signal::{Member, Sig};

/// Members a record or a tracker keeps at most: a fork bomb cannot grow them without bound.
#[cfg(target_os = "linux")]
pub(crate) const RECORDED_MAX: usize = 4096;
/// Distinct members a tracker remembers having counted; past it, `stopped` stops growing.
#[cfg(target_os = "linux")]
const COUNTED_MAX: usize = 65_536;
/// How many freeze passes a kill makes before it signals what it has.
const FREEZE_PASSES: usize = 512;

/// What one tracker knows about one run.
pub(crate) struct Tracker {
    session: i32,
    leader: Option<Member>,
    /// The leader's start: no member started before it.
    floor: u64,
    /// Members found, alive or a zombie at the last scan, with their start times (`/proc`).
    #[cfg(target_os = "linux")]
    seen: HashMap<i32, u64>,
    /// Distinct members ever found.
    ever: usize,
    /// Every member counted in `ever`, once each.
    #[cfg(target_os = "linux")]
    counted: HashSet<(i32, u64)>,
    session_open: bool,
    leader_reaped: bool,
    leader_killed: bool,
    finished: bool,
    lost: bool,
}

impl Tracker {
    /// The run whose session id is `session`, whose leader started at `floor`; `leader` is that
    /// process when it is still there, `recorded` what an earlier scan saw.
    pub(crate) fn new(
        session: i32,
        floor: u64,
        leader: Option<Member>,
        recorded: &[(i32, u64)],
    ) -> Self {
        let mut seen: HashMap<i32, u64> = recorded.iter().copied().collect();
        if let Some(leader) = leader {
            seen.insert(leader.pid, leader.start);
        }
        Self {
            session,
            leader,
            floor,
            ever: seen.len(),
            #[cfg(target_os = "linux")]
            counted: seen.iter().map(|(pid, start)| (*pid, *start)).collect(),
            #[cfg(target_os = "linux")]
            seen,
            // Without its leader, a session id proves nothing: it may be reused.
            session_open: leader.is_some(),
            leader_reaped: leader.is_none(),
            leader_killed: false,
            finished: false,
            lost: false,
        }
    }

    /// The leader is reaped (or about to be): the session is never matched again. `lost` when
    /// it ended by a signal the helper did not send.
    pub(crate) fn leader_reaped(&mut self, lost: bool) {
        self.leader_reaped = true;
        self.session_open = false;
        self.lost |= lost;
    }

    /// The leader's pid, until it was reaped: from then on it may name another process.
    pub(crate) fn leader_pid(&self) -> Option<i32> {
        let leader = self.leader.filter(|_| !self.leader_reaped);
        leader.map(|leader| leader.pid)
    }

    /// The helper sent the leader its `SIGKILL`.
    #[cfg(target_os = "linux")]
    pub(crate) fn leader_killed(&self) -> bool {
        self.leader_killed
    }

    /// Distinct processes ever found in the run.
    pub(crate) fn seen(&self) -> usize {
        self.ever
    }

    /// The members recorded now, at most [`RECORDED_MAX`].
    #[cfg(target_os = "linux")]
    pub(crate) fn recorded(&self) -> Vec<(i32, u64)> {
        let mut out: Vec<(i32, u64)> = self.seen.iter().map(|(p, s)| (*p, *s)).collect();
        out.sort_unstable();
        out.truncate(RECORDED_MAX);
        out
    }

    /// What a count reports beyond the members found: one when the run is lost.
    pub(crate) fn unknown(&self) -> usize {
        usize::from(self.lost)
    }

    /// The run's processes alive now.
    #[cfg(target_os = "linux")]
    pub(crate) fn members(&mut self) -> Vec<Member> {
        if self.finished {
            return Vec::new();
        }
        self.members_in(&crate::procfs::table())
    }

    /// [`Tracker::members`] over `table`.
    #[cfg(target_os = "linux")]
    pub(crate) fn members_in(&mut self, table: &[crate::procfs::Stat]) -> Vec<Member> {
        if self.finished {
            return Vec::new();
        }
        let in_session =
            |stat: &crate::procfs::Stat| stat.session == self.session && stat.start >= self.floor;
        let mut found: HashMap<i32, crate::procfs::Stat> = table
            .iter()
            .filter(|stat| {
                (self.session_open && in_session(stat))
                    || self.seen.get(&stat.pid) == Some(&stat.start)
            })
            .map(|stat| (stat.pid, *stat))
            .collect();
        loop {
            let before = found.len();
            for stat in table {
                if !found.contains_key(&stat.pid) && found.contains_key(&stat.ppid) {
                    found.insert(stat.pid, *stat);
                }
            }
            if found.len() == before {
                break;
            }
        }
        for stat in found.values() {
            self.seen.insert(stat.pid, stat.start);
            let key = (stat.pid, stat.start);
            if self.counted.len() < COUNTED_MAX && self.counted.insert(key) {
                self.ever += 1;
            }
        }
        // Forget what is gone, so the record stays bounded; a fork bomb past the cap keeps the
        // first members found.
        self.seen
            .retain(|pid, start| found.get(pid).is_some_and(|s| s.start == *start));
        if self.seen.len() > RECORDED_MAX {
            let keep: std::collections::HashSet<i32> =
                self.recorded().into_iter().map(|(pid, _)| pid).collect();
            self.seen.retain(|pid, _| keep.contains(pid));
        }
        let alive: Vec<Member> = found
            .values()
            .filter(|stat| !stat.dead)
            .map(|stat| Member {
                pid: stat.pid,
                start: stat.start,
            })
            .collect();
        self.finished = self.leader_reaped && alive.is_empty() && !self.lost;
        alive
    }

    /// Without `/proc`: the group, when it still answers.
    #[cfg(not(target_os = "linux"))]
    pub(crate) fn members(&mut self) -> Vec<Member> {
        let alive = rustix::process::Pid::from_raw(self.session)
            .is_some_and(|pid| rustix::process::test_kill_process_group(pid).is_ok());
        let _ = (self.floor, self.session_open, self.finished);
        if alive {
            vec![Member {
                pid: self.session,
                start: 0,
            }]
        } else {
            Vec::new()
        }
    }

    fn others(&mut self) -> Vec<Member> {
        let leader = self.leader;
        self.members()
            .into_iter()
            .filter(|member| Some(*member) != leader)
            .collect()
    }

    /// Sends `sig` to every member but the leader. Returns how many were signalled.
    pub(crate) fn signal(&mut self, sig: Sig) -> usize {
        let members = self.others();
        members.iter().filter(|member| send(**member, sig)).count()
    }

    /// Freezes every member but the leader until a pass finds no new one, then kills them. `true`
    /// when there was none, in two looks one after the other: a look reads `/proc` entry by entry
    /// and can miss the child of a process that ends meanwhile.
    pub(crate) fn kill_now(&mut self) -> bool {
        let mut frozen = std::collections::HashSet::new();
        for _ in 0..FREEZE_PASSES {
            let fresh: Vec<Member> = self
                .others()
                .into_iter()
                .filter(|member| !frozen.contains(member))
                .collect();
            if fresh.is_empty() {
                break;
            }
            for member in fresh {
                send(member, Sig::Stop);
                frozen.insert(member);
            }
        }
        let last = self.others();
        for member in &last {
            send(*member, Sig::Kill);
        }
        frozen.is_empty() && last.is_empty()
    }

    /// Stops the leader: from then on it starts nothing, and stays the parent of every process of
    /// the run that loses its own.
    pub(crate) fn stop_leader(&self) {
        if let Some(leader) = self.leader {
            send(leader, Sig::Stop);
        }
    }

    /// Kills the leader, last.
    pub(crate) fn kill_leader(&mut self) {
        if let Some(leader) = self.leader {
            self.leader_killed = true;
            send(leader, Sig::Kill);
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "group_tests.rs"]
mod tests;
