//! The threads around a run's leader: [`reap`] waits for its exit (without reaping first, to
//! read its CPU time), [`watch_left`] then follows what it left, and [`drop_run`] kills what a
//! dropped [`crate::Child`] still had.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use tokio::sync::watch;

use crate::child::Exit;
use crate::group::Tracker;

pub(crate) fn reap(
    pid: i32,
    started: Instant,
    exit: &watch::Sender<Option<Exit>>,
    tracker: &Mutex<Tracker>,
) {
    use rustix::process::{Pid, WaitId, WaitIdOptions, WaitOptions, waitid, waitpid};
    let Some(raw) = Pid::from_raw(pid) else {
        return;
    };
    while let Err(rustix::io::Errno::INTR) = waitid(
        WaitId::Pid(raw),
        WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
    ) {}
    // The leader is a zombie: its children are the helper's now. Claim them before anything
    // else can be adopted, and before the leader's pid is free.
    {
        let mut tracker = lock(tracker);
        tracker.leader_done();
        let _ = tracker.members();
    }
    let wall = started.elapsed();
    let cpu = leader_cpu(pid);
    let status = loop {
        match waitpid(Some(raw), WaitOptions::empty()) {
            Err(rustix::io::Errno::INTR) => {}
            other => break other.ok().flatten().map(|(_, status)| status),
        }
    };
    let _ = exit.send(Some(Exit {
        code: status.and_then(|status| status.exit_status()),
        signal: status.and_then(|status| status.terminating_signal()),
        wall,
        cpu,
    }));
}

pub(crate) fn lock(tracker: &Mutex<Tracker>) -> std::sync::MutexGuard<'_, Tracker> {
    match tracker.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Follows what the leader left until none of it is alive, reaping each claimed process as it
/// exits. Woken by the exit of any of them (a pidfd per process); where pidfds are missing it
/// looks again every second.
#[cfg(target_os = "linux")]
pub(crate) fn watch_left(tracker: &Mutex<Tracker>) {
    use rustix::event::{PollFd, PollFlags, poll};
    use rustix::process::{Pid, PidfdFlags, pidfd_open};
    loop {
        let members = lock(tracker).members();
        if members.is_empty() {
            return;
        }
        let fds: Vec<_> = members
            .iter()
            .filter_map(|member| pidfd_open(Pid::from_raw(member.pid)?, PidfdFlags::empty()).ok())
            .collect();
        if fds.is_empty() {
            std::thread::sleep(Duration::from_secs(1));
            continue;
        }
        let mut polled: Vec<PollFd<'_>> = fds
            .iter()
            .map(|fd| PollFd::new(fd, PollFlags::IN))
            .collect();
        let _ = poll(&mut polled, None);
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn watch_left(_tracker: &Mutex<Tracker>) {}

#[cfg(target_os = "linux")]
pub(crate) fn leader_cpu(pid: i32) -> Duration {
    crate::procfs::stat(pid).map_or(Duration::ZERO, |stat| crate::procfs::ticks(stat.cpu_ticks))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn leader_cpu(_pid: i32) -> Duration {
    Duration::ZERO
}

pub(crate) fn drop_run(tracker: &Mutex<Tracker>, record: Option<&std::path::Path>) {
    let mut tracker = lock(tracker);
    if tracker.members().is_empty() {
        if let Some(record) = record {
            let _ = std::fs::remove_file(record);
        }
        return;
    }
    // The record stays: a crash before the kill lands still finds the run at the next start.
    tracing::warn!("a run was dropped while alive: killing its processes");
    tracker.kill_now();
}
