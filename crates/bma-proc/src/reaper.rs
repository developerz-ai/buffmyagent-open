//! The thread around a run's trampoline: [`watch`] scans the run every [`SCAN_EVERY`] while
//! the trampoline lives (recording its members, so a trampoline killed by a hostile child still
//! leaves a list to stop), then reads how the program ended from the trampoline's name, reaps
//! the trampoline and reports the exit. [`drop_run`] kills what a dropped [`crate::Child`] had.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use tokio::sync::watch as channel;

use crate::child::Exit;
use crate::group::Tracker;
use crate::records::{Record, Records};

/// How often a live run is scanned and its record brought up to date.
pub(crate) const SCAN_EVERY: Duration = Duration::from_secs(5);

/// Where a run's record lives, to keep its members current.
pub(crate) struct Recording {
    pub(crate) records: Records,
    pub(crate) record: Record,
}

pub(crate) fn lock(tracker: &Mutex<Tracker>) -> std::sync::MutexGuard<'_, Tracker> {
    match tracker.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Scans `tracker` and rewrites the record when the members changed.
pub(crate) fn scan(tracker: &Mutex<Tracker>, recording: Option<&mut Recording>) {
    let members = {
        let mut tracker = lock(tracker);
        let _ = tracker.members();
        tracker.recorded()
    };
    if let Some(recording) = recording
        && members != recording.record.members
    {
        recording.record.members = members;
        if recording.records.write(&recording.record).is_err() {
            tracing::warn!("a run's record could not be brought up to date");
        }
    }
}

/// Waits for the trampoline `pid` to end, scanning meanwhile; reaps it; sends the exit.
#[cfg(target_os = "linux")]
pub(crate) fn watch(
    pid: i32,
    started: Instant,
    exit: &channel::Sender<Option<Exit>>,
    tracker: &Mutex<Tracker>,
    mut recording: Option<Recording>,
) {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use rustix::process::{Pid, PidfdFlags, WaitId, WaitIdOptions, WaitOptions, waitid, waitpid};
    let Some(raw) = Pid::from_raw(pid) else {
        return;
    };
    if let Ok(fd) = pidfd_open_retry(raw, PidfdFlags::empty()) {
        let every = Timespec::try_from(SCAN_EVERY).unwrap_or(Timespec {
            tv_sec: 5,
            tv_nsec: 0,
        });
        loop {
            let mut polled = [PollFd::new(&fd, PollFlags::IN)];
            match poll(&mut polled, Some(&every)) {
                Ok(0) => scan(tracker, recording.as_mut()),
                Err(rustix::io::Errno::INTR) => {}
                _ => break,
            }
        }
    }
    while let Err(rustix::io::Errno::INTR) = waitid(
        WaitId::Pid(raw),
        WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
    ) {}
    // A zombie now: its name and its CPU time are still readable.
    let end = crate::procfs::comm(pid)
        .as_deref()
        .and_then(crate::supervise::program_end);
    let wall = started.elapsed();
    let cpu = leader_cpu(pid);
    let status = {
        // Reaped and forgotten in one critical section: a pid reused after the reap is never
        // taken for this trampoline.
        let mut leaders = crate::adopt::registry();
        let status = loop {
            match waitpid(Some(raw), WaitOptions::empty()) {
                Err(rustix::io::Errno::INTR) => {}
                other => break other.ok().flatten().map(|(_, status)| status),
            }
        };
        leaders.remove(&pid);
        status
    };
    let killed_by = status.and_then(|status| status.terminating_signal());
    let foreign = killed_by.is_some() && !lock(tracker).leader_killed();
    let lost = foreign && crate::adopt::unknown_children(&lock(tracker).recorded());
    lock(tracker).leader_reaped(lost);
    if lost {
        tracing::warn!("a run's trampoline was killed: processes of the run may be left");
    }
    scan(tracker, recording.as_mut());
    use crate::supervise::ProgramEnd;
    let (code, signal) = match end {
        Some(ProgramEnd::Exited(code)) if killed_by.is_none() => (Some(code), None),
        Some(ProgramEnd::Signalled(signal)) if killed_by.is_none() => (None, Some(signal)),
        _ => (status.and_then(|status| status.exit_status()), killed_by),
    };
    let _ = exit.send(Some(Exit {
        code,
        signal,
        wall,
        cpu,
    }));
}

/// A pidfd of a child that has just started (a fresh pid is always a valid target).
#[cfg(target_os = "linux")]
fn pidfd_open_retry(
    pid: rustix::process::Pid,
    flags: rustix::process::PidfdFlags,
) -> rustix::io::Result<std::os::fd::OwnedFd> {
    loop {
        match rustix::process::pidfd_open(pid, flags) {
            Err(rustix::io::Errno::INTR) => {}
            other => return other,
        }
    }
}

/// Without pidfds or `/proc`: wait and reap.
#[cfg(not(target_os = "linux"))]
pub(crate) fn watch(
    pid: i32,
    started: Instant,
    exit: &channel::Sender<Option<Exit>>,
    tracker: &Mutex<Tracker>,
    _recording: Option<Recording>,
) {
    use rustix::process::{Pid, WaitOptions, waitpid};
    let Some(raw) = Pid::from_raw(pid) else {
        return;
    };
    let status = loop {
        match waitpid(Some(raw), WaitOptions::empty()) {
            Err(rustix::io::Errno::INTR) => {}
            other => break other.ok().flatten().map(|(_, status)| status),
        }
    };
    crate::adopt::registry().remove(&pid);
    lock(tracker).leader_reaped(false);
    let _ = exit.send(Some(Exit {
        code: status.and_then(|status| status.exit_status()),
        signal: status.and_then(|status| status.terminating_signal()),
        wall: started.elapsed(),
        cpu: Duration::ZERO,
    }));
}

#[cfg(target_os = "linux")]
pub(crate) fn leader_cpu(pid: i32) -> Duration {
    crate::procfs::stat(pid).map_or(Duration::ZERO, |stat| crate::procfs::ticks(stat.cpu_ticks))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn leader_cpu(_pid: i32) -> Duration {
    Duration::ZERO
}

/// Kills what a dropped run still has: every member, the trampoline last. The record stays
/// until nothing is left, so a crash before the kill lands still finds the run.
pub(crate) fn drop_run(tracker: &Mutex<Tracker>, record: Option<&std::path::Path>) {
    let mut tracker = lock(tracker);
    if !tracker.members().is_empty() {
        tracing::warn!("a run was dropped while alive: killing its processes");
        tracker.kill_now();
        let until = Instant::now() + Duration::from_secs(5);
        while tracker.members().len() > 1 && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
        tracker.kill_leader();
        return;
    }
    if let Some(record) = record {
        let _ = std::fs::remove_file(record);
    }
}
