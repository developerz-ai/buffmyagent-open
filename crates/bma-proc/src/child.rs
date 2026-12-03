//! [`Child`]: one started run. Its own session and group, its output, its stop and its meter.
//!
//! The leader is reaped by a thread of its own: it waits without reaping (`waitid` with
//! `WNOWAIT`), reads the leader's CPU time while it is still a zombie, then reaps it. The same
//! thread then watches what the leader left: processes the helper adopted and the run claimed
//! ([`crate::adopt`]), reaped as they exit, until none is left. Dropping a [`Child`] kills every
//! process of the run that is still alive, on a thread of its own (the scan reads `/proc`): a
//! run never outlives its handle by accident.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bma_broker::Needles;
use bma_shim::run_gate::RunTree;
use bma_types::Code;
use tokio::sync::watch;

use crate::group::{Member, Tracker};
use crate::output::{Lines, start as start_output};
use crate::reaper::{drop_run, leader_cpu, reap, watch_left};
use crate::records::Record;
use crate::spawn::Spawner;
use crate::stop::{Ladder, StopMode, Stopped, count, stop};

/// How a run's leader ended, with its meter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Exit {
    /// Its exit status, when it exited.
    pub code: Option<i32>,
    /// The signal that ended it, when one did.
    pub signal: Option<i32>,
    /// From spawn to exit.
    pub wall: Duration,
    /// Its CPU time and that of the descendants it reaped.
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
}

pub(crate) fn start(
    spawner: &Spawner,
    run: &str,
    mut command: std::process::Command,
    redact: &Needles,
) -> Result<Child, Code> {
    // The leader is registered before any claim can run, so it is never taken for an orphan.
    let mut registry = crate::adopt::registry();
    let mut started_child = command.spawn().map_err(|_| Code::HelperUnsupported)?;
    let started = Instant::now();
    let pid = i32::try_from(started_child.id()).map_err(|_| Code::HelperUnsupported)?;
    registry.leader(pid);
    drop(registry);
    let start_ticks = leader_start(pid);
    let tracker = Arc::new(Mutex::new(Tracker::new(
        pid,
        start_ticks,
        Some(Member {
            pid,
            start: start_ticks,
        }),
    )));
    let piped = (started_child.stdout.take(), started_child.stderr.take());
    let stdin = started_child.stdin.take();
    // The std handle is never waited on: the reaper thread below owns the pid.
    drop(started_child);
    let (exit_tx, exit) = watch::channel(None);
    let watched = Arc::clone(&tracker);
    std::thread::Builder::new()
        .name(format!("bma-proc-reap-{pid}"))
        .spawn(move || {
            reap(pid, started, &exit_tx, &watched);
            crate::adopt::leader_gone(pid);
            watch_left(&watched);
        })
        .map_err(|_| Code::HelperUnsupported)?;
    let mut child = Child {
        pid,
        started,
        tracker,
        exit,
        lines: Mutex::new(None),
        stdin: Mutex::new(None),
        ladder: spawner.ladder,
        record: None,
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
    if let Some(records) = &spawner.records {
        child.record = Some(records.write(&Record {
            run: run.to_owned(),
            pid,
            group: pid,
            start: start_ticks,
            boot: crate::records::boot_id(),
        })?);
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

    /// Waits for the leader to end.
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

    /// The leader's exit, if it ended.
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
