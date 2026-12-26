//! The thread around a run's trampoline: [`watch`] scans the run every [`SCAN_EVERY`] while
//! the trampoline lives and once more while it is a zombie (recording its members, so a
//! trampoline killed by a hostile child still leaves a list to stop), then reads how the program
//! ended from the trampoline's name, reaps the trampoline and reports the exit. [`drop_run`]
//! kills what a dropped [`crate::Child`] had; [`Abort`] what a failed start had.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use tokio::sync::watch as channel;

use crate::child::Exit;
use crate::group::Tracker;
use crate::records::{Record, Records};

/// How often a live run is scanned and its record brought up to date.
#[cfg(target_os = "linux")]
pub(crate) const SCAN_EVERY: Duration = Duration::from_secs(5);

/// Where a run's record lives, to keep its members current. Only the Linux member scan (it
/// needs `/proc`) rewrites a record, so elsewhere it is carried and never read.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct Recording {
    pub(crate) records: Records,
    pub(crate) record: Record,
    /// The record was removed (by a stop or a recovery): never written again.
    pub(crate) gone: bool,
}

pub(crate) fn lock(tracker: &Mutex<Tracker>) -> std::sync::MutexGuard<'_, Tracker> {
    match tracker.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Scans `tracker` and rewrites the record when the members changed.
#[cfg(target_os = "linux")]
pub(crate) fn scan(tracker: &Mutex<Tracker>, recording: Option<&mut Recording>) {
    let members = {
        let mut tracker = lock(tracker);
        let _ = tracker.members();
        tracker.recorded()
    };
    if let Some(recording) = recording
        && !recording.gone
        && members != recording.record.members
    {
        recording.record.members = members;
        // Only a record that is still there is replaced: a stop or a recovery that removed it
        // is never undone.
        match recording.records.replace(&recording.record) {
            Ok(true) => {}
            Ok(false) => recording.gone = true,
            Err(_) => tracing::warn!("a run's record could not be brought up to date"),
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
    // A zombie now: its pid, so the session id, is still this run's. Record every member
    // while the session is matched; its name and its CPU time are still readable.
    scan(tracker, recording.as_mut());
    let end = crate::procfs::comm(pid)
        .as_deref()
        .and_then(crate::supervise::program_end);
    let wall = started.elapsed();
    let cpu = leader_cpu(pid);
    // From the reap on, the pid and the session id may name other processes.
    lock(tracker).leader_reaped(false);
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
    // Any end of the trampoline the helper did not cause leaves the run lost: the trampoline
    // exits by its own rule only once it has no child left (and, not dumpable, no other
    // process of the user can make it do anything else).
    let foreign = killed_by.is_some() && !lock(tracker).leader_killed();
    if foreign {
        lock(tracker).leader_reaped(true);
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

/// The longest it may take until a dropped run, or one that failed to start, is gone.
const GONE_WITHIN: Duration = Duration::from_secs(5);
/// How long after a look the next one starts.
#[cfg(target_os = "linux")]
const LOOK_AGAIN: Duration = Duration::from_millis(5);

/// Whether the trampoline `leader` starts nothing any more: it is stopped, or it has ended.
#[cfg(target_os = "linux")]
fn starts_nothing(leader: i32) -> bool {
    use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};
    let state = WaitIdOptions::STOPPED | WaitIdOptions::EXITED;
    let look = WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
    let running = |pid| match waitid(WaitId::Pid(pid), state | look) {
        Ok(state) => state.is_none(),
        Err(error) => error == rustix::io::Errno::INTR,
    };
    !Pid::from_raw(leader).is_some_and(running)
}

/// Ends a whole run, its trampoline last. The trampoline is stopped first ([`Tracker`] says why),
/// then every process below it is killed until nobody is found, or `within` is over. Every way a run
/// ends by force ends here: the last step of a stop ([`crate::stop`]) too.
pub(crate) fn end(tracker: &Mutex<Tracker>, within: Duration) {
    lock(tracker).stop_leader();
    #[cfg(target_os = "linux")]
    {
        let until = Instant::now() + within;
        loop {
            // Asked before the look: what a trampoline started before it stopped is there by then.
            let stopped = lock(tracker).leader_pid().is_none_or(starts_nothing);
            if lock(tracker).kill_now() && stopped {
                break;
            }
            if Instant::now() >= until {
                tracing::warn!("a killed run still has processes");
                break;
            }
            std::thread::sleep(LOOK_AGAIN);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = within;
        lock(tracker).kill_now();
    }
    lock(tracker).kill_leader();
}

/// Kills what a dropped run still has: every member, the trampoline last. The record stays
/// until nothing is left, so a crash before the kill lands still finds the run.
pub(crate) fn drop_run(tracker: &Mutex<Tracker>, record: Option<&std::path::Path>) {
    let alive = !lock(tracker).members().is_empty();
    if alive {
        tracing::warn!("a run was dropped while alive: killing its processes");
        end(tracker, GONE_WITHIN);
        return;
    }
    if let Some(record) = record {
        let _ = std::fs::remove_file(record);
    }
}

/// Kills and reaps a trampoline whose run never got its `Child`.
pub(crate) struct Abort {
    pub(crate) pid: i32,
    pub(crate) tracker: Option<std::sync::Arc<Mutex<Tracker>>>,
}

impl Abort {
    pub(crate) fn disarm(mut self) {
        self.tracker = None;
    }
}

impl Drop for Abort {
    fn drop(&mut self) {
        let Some(tracker) = self.tracker.take() else {
            return;
        };
        tracing::warn!("a run failed to start after its trampoline did: killing it");
        end(&tracker, GONE_WITHIN);
        let mut leaders = crate::adopt::registry();
        if let Some(pid) = rustix::process::Pid::from_raw(self.pid) {
            use rustix::process::{WaitOptions, waitpid};
            while let Err(rustix::io::Errno::INTR) = waitpid(Some(pid), WaitOptions::empty()) {}
        }
        leaders.remove(&self.pid);
    }
}

#[cfg(target_os = "linux")]
#[cfg(test)]
#[path = "reaper_tests.rs"]
mod tests;
