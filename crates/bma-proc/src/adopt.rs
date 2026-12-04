//! The helper as the backstop child subreaper (Linux).
//!
//! Each run's trampoline is its own subreaper for the run's whole life ([`crate::trampoline`]),
//! so a run's processes never reach the helper while the trampoline lives. Only when a
//! trampoline is killed by something other than the helper do its children come here. The
//! helper never claims them for a run (they may be any run's): the run follows what it recorded
//! and reports itself lost when something may be missing ([`crate::group`]), and the helper
//! [`sweep`]s: a child of the helper that has stayed a zombie for [`ZOMBIE_GRACE`] and is not a
//! run's trampoline is reaped. The grace leaves every process the helper started itself to the
//! code that waits for it (each of those waits is bounded well below it).
//!
//! Locks: [`registry`] holds the trampolines' pids only, and no `/proc` walk or spawn runs under
//! it. A trampoline's pid is removed in the same critical section as its reap, so a pid reused
//! after that reap is never mistaken for it.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

static ON: AtomicBool = AtomicBool::new(false);
static LEADERS: Mutex<BTreeSet<i32>> = Mutex::new(BTreeSet::new());

/// How long a zombie child of the helper may wait for its own reaper before the helper reaps it.
pub const ZOMBIE_GRACE: Duration = Duration::from_secs(60);
/// How often the helper looks for zombie children.
const SWEEP_EVERY: Duration = Duration::from_secs(10);

/// The trampolines this process started and has not reaped yet.
pub(crate) fn registry() -> MutexGuard<'static, BTreeSet<i32>> {
    match LEADERS.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// True once [`adopt_orphans`] made this process the subreaper.
pub(crate) fn on() -> bool {
    ON.load(Ordering::SeqCst)
}

/// Makes this process the backstop child subreaper (Linux) and starts its sweep. The daemon
/// calls it once at start; a test process may too. `false` where the system has none: the
/// children of a killed trampoline then go to `init`, and the run reports itself lost.
#[must_use]
pub fn adopt_orphans() -> bool {
    #[cfg(target_os = "linux")]
    let on = rustix::process::set_child_subreaper(Some(rustix::process::getpid())).is_ok();
    #[cfg(not(target_os = "linux"))]
    let on = false;
    if on && !ON.swap(true, Ordering::SeqCst) {
        let started = std::thread::Builder::new()
            .name("bma-proc-orphans".into())
            .spawn(|| {
                let mut zombies = HashMap::new();
                loop {
                    std::thread::sleep(SWEEP_EVERY);
                    sweep(&mut zombies, Instant::now());
                }
            });
        if started.is_err() {
            tracing::warn!("no thread to reap orphans: a killed run's processes stay zombies");
        }
    }
    on
}

/// True when a child of this process may belong to a run whose trampoline was killed: a live
/// child outside this process's own session that is not a trampoline and not in `known`.
/// Without the subreaper role nothing is seen here, and the answer is `true`.
#[cfg(target_os = "linux")]
pub(crate) fn unknown_children(known: &[(i32, u64)]) -> bool {
    if !on() {
        return true;
    }
    let me = rustix::process::getpid().as_raw_nonzero().get();
    let Some(own) = crate::procfs::stat(me).map(|stat| stat.session) else {
        return true;
    };
    let table = crate::procfs::table();
    let leaders = registry().clone();
    table.iter().any(|stat| {
        stat.ppid == me
            && !stat.dead
            && stat.session != own
            && !leaders.contains(&stat.pid)
            && !known.contains(&(stat.pid, stat.start))
    })
}

/// One sweep: reaps every zombie child that is not a trampoline and was a zombie, with the same
/// start, for [`ZOMBIE_GRACE`]. `zombies` carries when each was first seen. Answers how many.
#[cfg(target_os = "linux")]
pub(crate) fn sweep(zombies: &mut HashMap<(i32, u64), Instant>, now: Instant) -> usize {
    use rustix::process::{Pid, WaitOptions, waitpid};
    let me = rustix::process::getpid().as_raw_nonzero().get();
    let found: Vec<(i32, u64)> = crate::procfs::table()
        .into_iter()
        .filter(|stat| stat.ppid == me && stat.dead)
        .map(|stat| (stat.pid, stat.start))
        .collect();
    zombies.retain(|key, _| found.contains(key));
    let mut reaped = 0;
    for key in found {
        let since = *zombies.entry(key).or_insert(now);
        if now.duration_since(since) < ZOMBIE_GRACE {
            continue;
        }
        let leaders = registry();
        let same = crate::procfs::stat(key.0).is_some_and(|stat| stat.start == key.1);
        if leaders.contains(&key.0) || !same {
            continue;
        }
        if let Some(pid) = Pid::from_raw(key.0)
            && matches!(waitpid(Some(pid), WaitOptions::NOHANG), Ok(Some(_)))
        {
            zombies.remove(&key);
            reaped += 1;
        }
    }
    reaped
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn sweep(_zombies: &mut HashMap<(i32, u64), Instant>, _now: Instant) -> usize {
    0
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_zombie_child_no_one_waits_for_is_reaped_after_the_grace() {
        let child = std::process::Command::new("true").spawn().unwrap();
        let pid = i32::try_from(child.id()).unwrap();
        // Nobody will wait for it: it stays a zombie child of this process.
        drop(child);
        let zombie = || crate::procfs::stat(pid).is_some_and(|stat| stat.dead);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !zombie() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(zombie());
        let mut seen = HashMap::new();
        let now = Instant::now();
        sweep(&mut seen, now);
        assert!(zombie(), "within the grace it is left to its own reaper");
        sweep(&mut seen, now + ZOMBIE_GRACE);
        assert!(crate::procfs::stat(pid).is_none(), "reaped");
        // A trampoline is never swept, however long it waits.
        let child = std::process::Command::new("true").spawn().unwrap();
        let pid = i32::try_from(child.id()).unwrap();
        drop(child);
        registry().insert(pid);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !crate::procfs::stat(pid).is_some_and(|s| s.dead) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        sweep(&mut seen, now);
        sweep(&mut seen, now + ZOMBIE_GRACE);
        assert!(
            crate::procfs::stat(pid).is_some(),
            "a trampoline is its own thread's"
        );
        registry().remove(&pid);
        let _ = rustix::process::waitpid(
            rustix::process::Pid::from_raw(pid),
            rustix::process::WaitOptions::empty(),
        );
    }
}
