//! A run's processes, as the kernel sees them, and the signals that reach all of them.
//!
//! A run starts as the leader of a new session (the trampoline's `setsid()`) and, on Linux, as a
//! child subreaper: a descendant whose parent exits is re-parented to the leader rather than to
//! `init`. So a grandchild that double-forks and calls `setsid()` to leave still has a parent
//! inside the run. [`Tracker::members`] reads `/proc` every time:
//!
//! 1. every process of the run's session,
//! 2. every process seen before, still alive with the same start time (one that left the
//!    session after it was seen),
//! 3. every descendant of those, by parent id, to a fixed point.
//!
//! A kill first freezes (`SIGSTOP`) everything found, again and again until a pass finds nothing
//! new: a stopped process cannot fork, so a fork bomb cannot outrun it. Then `SIGKILL` to all.
//! Each signal goes through a pidfd opened before the start time is compared, so a recycled pid
//! is never signalled.
//!
//! Other Unix systems have no `/proc`: the group is signalled with `kill(-pgid)` and a survivor
//! is counted when the group still answers. Grandchildren that leave the group are not found
//! there (owner-blocked: macOS).

use std::collections::HashMap;

/// A process of the run: its pid and start time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Member {
    pub pid: i32,
    pub start: u64,
}

/// What one tracker knows about one run's session.
pub(crate) struct Tracker {
    session: i32,
    uid: u32,
    seen: HashMap<i32, u64>,
}

/// How many freeze passes a kill makes before it signals what it has.
const FREEZE_PASSES: usize = 512;

#[derive(Clone, Copy)]
pub(crate) enum Sig {
    Interrupt,
    Terminate,
    Stop,
    Kill,
}

impl Sig {
    fn raw(self) -> rustix::process::Signal {
        use rustix::process::Signal;
        match self {
            Sig::Interrupt => Signal::INT,
            Sig::Terminate => Signal::TERM,
            Sig::Stop => Signal::STOP,
            Sig::Kill => Signal::KILL,
        }
    }
}

impl Tracker {
    /// The run whose session id is `session`; `leader` is its first process when known.
    pub(crate) fn new(session: i32, leader: Option<Member>) -> Self {
        let mut seen = HashMap::new();
        if let Some(leader) = leader {
            seen.insert(leader.pid, leader.start);
        }
        Self {
            session,
            uid: rustix::process::getuid().as_raw(),
            seen,
        }
    }

    /// Distinct processes ever found in the run.
    pub(crate) fn seen(&self) -> usize {
        self.seen.len()
    }

    /// The run's processes alive now (not exited, not zombies).
    #[cfg(target_os = "linux")]
    pub(crate) fn members(&mut self) -> Vec<Member> {
        let table = crate::procfs::table(self.uid);
        let mut found: HashMap<i32, crate::procfs::Stat> = table
            .iter()
            .filter(|stat| {
                stat.session == self.session || self.seen.get(&stat.pid) == Some(&stat.start)
            })
            .map(|stat| (stat.pid, *stat))
            .collect();
        loop {
            let before = found.len();
            for stat in &table {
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
        }
        found
            .values()
            .filter(|stat| !stat.dead)
            .map(|stat| Member {
                pid: stat.pid,
                start: stat.start,
            })
            .collect()
    }

    /// Without `/proc`: the group, when it still answers.
    #[cfg(not(target_os = "linux"))]
    pub(crate) fn members(&mut self) -> Vec<Member> {
        let alive = rustix::process::Pid::from_raw(self.session)
            .is_some_and(|pid| rustix::process::test_kill_process_group(pid).is_ok());
        self.seen.entry(self.session).or_insert(0);
        if alive {
            vec![Member {
                pid: self.session,
                start: 0,
            }]
        } else {
            Vec::new()
        }
    }

    /// Sends `sig` to every member now. Returns how many were signalled.
    pub(crate) fn signal(&mut self, sig: Sig) -> usize {
        let members = self.members();
        members
            .iter()
            .filter(|member| send(**member, sig.raw()))
            .count()
    }

    /// Freezes every member until a pass finds no new one, then kills them all.
    pub(crate) fn kill_now(&mut self) {
        let mut frozen = std::collections::HashSet::new();
        for _ in 0..FREEZE_PASSES {
            let fresh: Vec<Member> = self
                .members()
                .into_iter()
                .filter(|member| !frozen.contains(member))
                .collect();
            if fresh.is_empty() {
                break;
            }
            for member in fresh {
                send(member, Sig::Stop.raw());
                frozen.insert(member);
            }
        }
        for member in self.members() {
            send(member, Sig::Kill.raw());
        }
    }
}

/// Signals `member` if the pid still names the process that started at `member.start`.
#[cfg(target_os = "linux")]
fn send(member: Member, signal: rustix::process::Signal) -> bool {
    use rustix::process::{Pid, PidfdFlags, kill_process, pidfd_open, pidfd_send_signal};
    let Some(pid) = Pid::from_raw(member.pid) else {
        return false;
    };
    let same = || crate::procfs::stat(member.pid).is_some_and(|stat| stat.start == member.start);
    match pidfd_open(pid, PidfdFlags::empty()) {
        // The pidfd names one process for good: compare its start once it is held.
        Ok(fd) => same() && pidfd_send_signal(&fd, signal).is_ok(),
        Err(rustix::io::Errno::NOSYS) => same() && kill_process(pid, signal).is_ok(),
        Err(_) => false,
    }
}

#[cfg(not(target_os = "linux"))]
fn send(member: Member, signal: rustix::process::Signal) -> bool {
    rustix::process::Pid::from_raw(member.pid)
        .is_some_and(|pid| rustix::process::kill_process_group(pid, signal).is_ok())
}
