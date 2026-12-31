//! [`Child`]: one started run. Its own session and group, its output, its stop and its meter.
//!
//! The leader is the run's trampoline, the parent of the program and of everything the program
//! leaves behind ([`crate::trampoline`]). A thread of its own scans the run while it lives
//! ([`crate::reaper`]), then reads the program's end from the trampoline's name, reaps it and
//! reports the program's exit. [`Child::program_running`] says whether the program itself still
//! runs; [`Child::exited`] whether the whole run ended. Dropping a [`Child`] kills every process
//! of the run that is still alive, on a thread of its own: a run never outlives its handle by
//! accident.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bma_broker::Needles;
use bma_shim::run_gate::RunTree;
use bma_types::Code;
use tokio::sync::watch;

use crate::group::{Member, Tracker};
use crate::output::{Lines, start as start_output};
use crate::reaper::{Recording, drop_run, leader_cpu, watch};
use crate::records::Record;
use crate::spawn::Spawner;
use crate::stop::{Ladder, StopMode, Stopped, count, stop};

/// How a run ended, with its meter: the program's own exit code or signal, read from its
/// trampoline; the trampoline's when the program never started (`121`, `127`) or the
/// trampoline was killed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Exit {
    /// The exit status, when it exited.
    pub code: Option<i32>,
    /// The signal that ended it, when one did.
    pub signal: Option<i32>,
    /// From spawn to the end of the run's last process.
    pub wall: Duration,
    /// The CPU time of the run's processes the trampoline reaped.
    pub cpu: Duration,
}

/// One run's process tree.
pub struct Child {
    pid: i32,
    started: Instant,
    tracker: Arc<Mutex<Tracker>>,
    exit: watch::Receiver<Option<Exit>>,
    lines: Mutex<Option<Lines>>,
    stdin: Mutex<Option<tokio::process::ChildStdin>>,
    ladder: Ladder,
    record: Option<std::path::PathBuf>,
    /// The leader's start time, read from `/proc`.
    #[cfg(target_os = "linux")]
    start: u64,
}

pub(crate) fn start(
    spawner: &Spawner,
    run: &str,
    mut command: std::process::Command,
    redact: &Needles,
) -> Result<Child, Code> {
    // What the helper has open, and what it was started with itself, stays here: the trampoline would
    // hold it for as long as the run goes on.
    #[cfg(unix)]
    close_fds::set_fds_cloexec_threadsafe(3, &[]);
    let mut started_child = command.spawn().map_err(|_| Code::HelperUnsupported)?;
    let started = Instant::now();
    let pid = i32::try_from(started_child.id()).map_err(|_| Code::HelperUnsupported)?;
    // A trampoline is never swept as an orphan: its own thread below reaps it.
    crate::adopt::registry().insert(pid);
    let start_ticks = leader_start(pid);
    let tracker = Arc::new(Mutex::new(Tracker::new(
        pid,
        start_ticks,
        Some(Member {
            pid,
            start: start_ticks,
        }),
        &[],
    )));
    // Until the reaper thread owns the trampoline, a failure kills the run and reaps it.
    let guard = crate::reaper::Abort {
        pid,
        tracker: Some(Arc::clone(&tracker)),
    };
    let piped = (started_child.stdout.take(), started_child.stderr.take());
    let stdin = started_child.stdin.take();
    // The std handle is never waited on: the reaper thread below owns the pid.
    drop(started_child);
    let mut record_file = None;
    let recording = match &spawner.records {
        Some(records) => {
            let record = Record {
                run: run.to_owned(),
                pid,
                group: pid,
                start: start_ticks,
                boot: crate::records::boot_id(),
                members: vec![(pid, start_ticks)],
            };
            record_file = Some(records.write(&record)?);
            Some(Recording {
                records: records.clone(),
                record,
                gone: false,
            })
        }
        None => None,
    };
    let (exit_tx, exit) = watch::channel(None);
    let watched = Arc::clone(&tracker);
    std::thread::Builder::new()
        .name(format!("bma-proc-reap-{pid}"))
        .spawn(move || watch(pid, started, &exit_tx, &watched, recording))
        .map_err(|_| Code::HelperUnsupported)?;
    guard.disarm();
    // From here a failure drops the `Child`, which kills the run; its thread reaps it.
    let mut child = Child {
        pid,
        #[cfg(target_os = "linux")]
        start: start_ticks,
        started,
        tracker,
        exit,
        lines: Mutex::new(None),
        stdin: Mutex::new(None),
        ladder: spawner.ladder,
        record: record_file,
    };
    let (Some(stdout), Some(stderr)) = piped else {
        return Err(Code::HelperUnsupported);
    };
    let stdout =
        tokio::process::ChildStdout::from_std(stdout).map_err(|_| Code::HelperUnsupported)?;
    let stderr =
        tokio::process::ChildStderr::from_std(stderr).map_err(|_| Code::HelperUnsupported)?;
    child.lines = Mutex::new(Some(start_output(stdout, stderr, redact, spawner.output)));
    if let Some(stdin) = stdin {
        let stdin =
            tokio::process::ChildStdin::from_std(stdin).map_err(|_| Code::HelperUnsupported)?;
        child.stdin = Mutex::new(Some(stdin));
    }
    Ok(child)
}

#[cfg(target_os = "linux")]
fn leader_start(pid: i32) -> u64 {
    crate::procfs::stat(pid).map_or(0, |stat| stat.start)
}

#[cfg(not(target_os = "linux"))]
fn leader_start(_pid: i32) -> u64 {
    0
}

impl Child {
    /// The leader's pid.
    #[must_use]
    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// The run's session and group (both the leader's pid): what `RunHandles::attach` takes.
    #[must_use]
    pub fn tree(&self) -> RunTree {
        RunTree {
            session: self.pid,
            group: self.pid,
        }
    }

    /// The output, once: later calls get `None`.
    pub fn lines(&self) -> Option<Lines> {
        self.lines.lock().ok()?.take()
    }

    /// The stdin pipe, once, when the spec asked for one.
    pub fn take_stdin(&self) -> Option<tokio::process::ChildStdin> {
        self.stdin.lock().ok()?.take()
    }

    /// Whether the program itself still runs: `false` once it ended, even while processes it
    /// left keep the run alive (read from the trampoline's name; without `/proc`, the run's).
    #[must_use]
    pub fn program_running(&self) -> bool {
        if self.exited().is_some() {
            return false;
        }
        // Once the trampoline is reaped its pid may name another process.
        if crate::reaper::lock(&self.tracker).leader_pid().is_none() {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            std::fs::read_to_string(format!("/proc/{}/stat", self.pid))
                .is_ok_and(|text| crate::supervise::program_running_in(&text, self.start))
        }
        #[cfg(not(target_os = "linux"))]
        true
    }

    /// Waits for the run to end: the program and every process it left.
    pub async fn wait(&self) -> Exit {
        let mut exit = self.exit.clone();
        loop {
            if let Some(done) = *exit.borrow_and_update() {
                return done;
            }
            if exit.changed().await.is_err() {
                return Exit {
                    code: None,
                    signal: None,
                    wall: self.started.elapsed(),
                    cpu: Duration::ZERO,
                };
            }
        }
    }

    /// The run's exit, once its last process ended.
    #[must_use]
    pub fn exited(&self) -> Option<Exit> {
        *self.exit.borrow()
    }

    /// Wall time so far, or until the leader's exit.
    #[must_use]
    pub fn wall_time(&self) -> Duration {
        self.exited()
            .map_or_else(|| self.started.elapsed(), |exit| exit.wall)
    }

    /// CPU time so far (the leader and the descendants it reaped), or at its exit.
    #[must_use]
    pub fn cpu_time(&self) -> Duration {
        self.exited()
            .map_or_else(|| leader_cpu(self.pid), |exit| exit.cpu)
    }

    /// Stops every process of the run, the leader and anything that left its group included,
    /// and says what the kernel still shows. The crash record goes once nothing survives.
    pub async fn stop(&self, mode: StopMode) -> Stopped {
        let stopped = stop(&self.tracker, self.ladder, mode).await;
        if stopped.survivors == 0 {
            self.forget_record();
        }
        stopped
    }

    /// Freezes and kills every process of the run now, without waiting (a refused attach).
    pub(crate) fn kill_now(&self) {
        crate::reaper::lock(&self.tracker).kill_now();
    }

    /// The run's live processes now, read from the kernel.
    #[must_use]
    pub fn alive(&self) -> Stopped {
        count(&self.tracker)
    }

    fn forget_record(&self) {
        if let Some(record) = &self.record {
            let _ = std::fs::remove_file(record);
        }
    }
}

impl Drop for Child {
    /// The scan and the kill run on a thread of their own: a drop on the runtime never waits on
    /// `/proc` or on the tracker's lock.
    fn drop(&mut self) {
        let tracker = Arc::clone(&self.tracker);
        let record = self.record.take();
        let killed = std::thread::Builder::new()
            .name(format!("bma-proc-drop-{}", self.pid))
            .spawn(move || drop_run(&tracker, record.as_deref()));
        if killed.is_err() {
            tracing::warn!("no thread for a dropped run: killing its processes here");
            drop_run(&self.tracker, self.record.as_deref());
        }
    }
}
