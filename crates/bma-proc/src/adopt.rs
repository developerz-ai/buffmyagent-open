//! The helper as the child subreaper (Linux): a process of a run whose leader exits is
//! re-parented to the helper, never to `init`, so it can still be found, stopped and reaped.
//!
//! While the leader lives it is the run's subreaper (the trampoline): every descendant that
//! loses its parent goes to it and stays a descendant. When the leader itself exits, its
//! children (an escapee that called `setsid()` among them) go to the helper. The run claims them
//! there ([`claim`]): a child of the helper that is not a run leader, not in the helper's own
//! session (the helper's direct children, `op` or `bws`, are), not claimed by another run, and
//! started after this run's leader. A claimed process is a member of the run for good: the
//! tracker follows it and its descendants, a stop reaches it, and once it exits the helper reaps
//! it ([`reap`]).
//!
//! Residual, stated: an orphan of something else the helper started (a CLI's own background
//! process that left the helper's session) that is adopted while a run's leader is exiting, and
//! started after that run, is claimed by that run and stopped with it. Two runs whose leaders
//! exit at the same instant may claim each other's escapees: each escapee is still claimed, by
//! one run, and stopped with it; none is missed.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};

use crate::group::Member;

static ON: AtomicBool = AtomicBool::new(false);
static REGISTRY: Mutex<Registry> = Mutex::new(Registry::new());

/// Run leaders this process started, and adopted processes a run claimed.
pub(crate) struct Registry {
    leaders: BTreeSet<i32>,
    claimed: BTreeMap<i32, u64>,
}

impl Registry {
    const fn new() -> Self {
        Self {
            leaders: BTreeSet::new(),
            claimed: BTreeMap::new(),
        }
    }

    /// `pid` is a run leader: never claimed, never reaped here (its own thread reaps it).
    pub(crate) fn leader(&mut self, pid: i32) {
        self.leaders.insert(pid);
    }
}

/// The registry, held across a leader's spawn so a claim never sees it unregistered.
pub(crate) fn registry() -> MutexGuard<'static, Registry> {
    match REGISTRY.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Makes this process the child subreaper (Linux). The daemon calls it once at start; a test
/// process may too. `false` where the system has none: an escapee whose leader exited is then
/// re-parented to `init` and not found (owner-blocked: macOS).
#[must_use]
pub fn adopt_orphans() -> bool {
    #[cfg(target_os = "linux")]
    let on = rustix::process::set_child_subreaper(Some(rustix::process::getpid())).is_ok();
    #[cfg(not(target_os = "linux"))]
    let on = false;
    if on {
        ON.store(true, Ordering::SeqCst);
    }
    on
}

/// The leader `pid` was reaped.
pub(crate) fn leader_gone(pid: i32) {
    registry().leaders.remove(&pid);
}

/// Claims the helper's adopted children that started at `floor` or later (module docs).
#[cfg(target_os = "linux")]
pub(crate) fn claim(floor: u64) -> Vec<Member> {
    if !ON.load(Ordering::SeqCst) {
        return Vec::new();
    }
    let me = rustix::process::getpid().as_raw_nonzero().get();
    let Some(own_session) = crate::procfs::stat(me).map(|stat| stat.session) else {
        return Vec::new();
    };
    let mut registry = registry();
    let fresh: Vec<Member> = crate::procfs::table()
        .into_iter()
        .filter(|stat| {
            stat.ppid == me
                && !stat.dead
                && stat.session != own_session
                && stat.start >= floor
                && !registry.leaders.contains(&stat.pid)
                && registry.claimed.get(&stat.pid) != Some(&stat.start)
        })
        .map(|stat| Member {
            pid: stat.pid,
            start: stat.start,
        })
        .collect();
    for member in &fresh {
        registry.claimed.insert(member.pid, member.start);
    }
    fresh
}

/// Reaps every claimed process of `members` that exited: a zombie child of this process that is
/// not a leader. Returns how many were reaped.
#[cfg(target_os = "linux")]
pub(crate) fn reap(members: &HashMap<i32, u64>) -> usize {
    use rustix::process::{Pid, WaitOptions, waitpid};
    let me = rustix::process::getpid().as_raw_nonzero().get();
    let mut registry = registry();
    let mut reaped = 0;
    for (pid, start) in members {
        let ours = registry.claimed.get(pid) == Some(start) && !registry.leaders.contains(pid);
        let zombie = crate::procfs::stat(*pid)
            .is_some_and(|stat| stat.start == *start && stat.dead && stat.ppid == me);
        if !(ours && zombie) {
            continue;
        }
        let Some(raw) = Pid::from_raw(*pid) else {
            continue;
        };
        if matches!(waitpid(Some(raw), WaitOptions::NOHANG), Ok(Some(_))) {
            registry.claimed.remove(pid);
            reaped += 1;
        }
    }
    reaped
}
