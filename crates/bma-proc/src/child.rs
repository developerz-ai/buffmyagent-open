//! [`Child`]: one started run. Its own session and group, its output, its stop and its meter.
//!
//! The leader is reaped by a thread of its own: it waits without reaping (`waitid` with
//! `WNOWAIT`), reads the leader's CPU time while it is still a zombie, then reaps it. Dropping a
//! [`Child`] kills every process of the run that is still alive: a run never outlives its
//! handle by accident.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bma_broker::Needles;
use bma_shim::run_gate::RunTree;
use bma_types::Code;
use tokio::sync::watch;

use crate::group::{Member, Tracker};
use crate::output::{Lines, start as start_output};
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
    let mut started_child = command.spawn().map_err(|_| Code::HelperUnsupported)?;
    let started = Instant::now();
    let pid = i32::try_from(started_child.id()).map_err(|_| Code::HelperUnsupported)?;
    let start_ticks = leader_start(pid);
    let tracker = Arc::new(Mutex::new(Tracker::new(
        pid,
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
    std::thread::Builder::new()
        .name(format!("bma-proc-reap-{pid}"))
        .spawn(move || reap(pid, started, &exit_tx))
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

fn reap(pid: i32, started: Instant, exit: &watch::Sender<Option<Exit>>) {
    use rustix::process::{Pid, WaitId, WaitIdOptions, WaitOptions, waitid, waitpid};
    let Some(raw) = Pid::from_raw(pid) else {
        return;
    };
    while let Err(rustix::io::Errno::INTR) = waitid(
        WaitId::Pid(raw),
        WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
    ) {}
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

#[cfg(target_os = "linux")]
fn leader_cpu(pid: i32) -> Duration {
    crate::procfs::stat(pid).map_or(Duration::ZERO, |stat| crate::procfs::ticks(stat.cpu_ticks))
}

#[cfg(not(target_os = "linux"))]
fn leader_cpu(_pid: i32) -> Duration {
    Duration::ZERO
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
    fn drop(&mut self) {
        let mut tracker = match self.tracker.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if tracker.members().is_empty() {
            drop(tracker);
            self.forget_record();
            return;
        }
        tracing::warn!("a run was dropped while alive: killing its processes");
        tracker.kill_now();
    }
}
