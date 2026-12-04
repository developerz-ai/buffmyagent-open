//! One runner command (`npm ci`, `uv pip compile`, `docker pull`, `node --version`), run to its
//! end through `bma-proc`: its own session and group, the base environment, a daemon-made
//! directory. Its standard output is kept up to [`STDOUT_MAX`]; its standard error is dropped.
//!
//! A command ends at its timeout or at the request's `Cancel` (its group is killed), and while it
//! runs it is held in the enrolment's [`Commands`], so a kill stops it and counts it.

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bma_broker::{Needles, Refusal};
use bma_capability::{Cancel, Stopped};
use bma_proc::{
    Child, ChildEnv, CommandSpec, Output, Program, Sandbox, Spawner, Stdin, StopMode, Stream,
    WorkDir,
};
use bma_types::Code;

/// The most standard output a runner command may print that is kept.
pub const STDOUT_MAX: usize = 4 * 1024 * 1024;

/// How a command ended.
#[derive(Debug)]
pub struct Ran {
    /// Its exit status, when it exited.
    pub code: Option<i32>,
    /// Its standard output, cut at [`STDOUT_MAX`].
    pub stdout: Vec<u8>,
}

impl Ran {
    /// True for exit status 0.
    #[must_use]
    pub fn ok(&self) -> bool {
        self.code == Some(0)
    }
}

/// The runner commands of one enrolment running now.
#[derive(Default)]
pub struct Commands {
    live: Mutex<HashMap<u64, Arc<Child>>>,
    next: AtomicU64,
}

impl Commands {
    fn hold(&self, child: &Arc<Child>) -> u64 {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut live) = self.live.lock() {
            live.insert(id, Arc::clone(child));
        }
        id
    }

    fn drop_id(&self, id: u64) {
        if let Ok(mut live) = self.live.lock() {
            live.remove(&id);
        }
    }

    /// Kills every command running now, by group, and says what the kernel still shows.
    pub async fn stop_all(&self) -> Stopped {
        let children: Vec<Arc<Child>> = self
            .live
            .lock()
            .map(|live| live.values().cloned().collect())
            .unwrap_or_default();
        let mut total = Stopped::default();
        for child in children {
            let one = child.stop(StopMode::Kill).await;
            total.stopped = total.stopped.saturating_add(one.stopped);
            total.survivors = total.survivors.saturating_add(one.survivors);
        }
        total
    }
}

/// How commands run: the spawner, where they are held, and the request's cancel.
pub struct How<'a> {
    /// Starts each command.
    pub spawner: &'a Spawner,
    /// Holds each while it runs.
    pub commands: &'a Commands,
    /// Ends each when it fires.
    pub cancel: Cancel,
}

static NEXT: AtomicU64 = AtomicU64::new(0);

/// A fresh run name for a command of `kind`.
#[must_use]
pub fn run_name(kind: &str) -> String {
    format!(
        "mcp-{kind}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

/// Runs `program args` in `cwd` with `env`, for at most `timeout` and until `how.cancel` fires.
///
/// # Errors
///
/// `X_HELPER_TIMEOUT` cause `runner` when it ran too long, cause `cancelled` on a cancel (it is
/// killed with its group either way), the spawn's refusal.
pub async fn run(
    how: &How<'_>,
    program: Program,
    args: Vec<OsString>,
    env: ChildEnv,
    cwd: WorkDir,
    timeout: Duration,
) -> Result<Ran, Refusal> {
    let child = how.spawner.spawn(
        &run_name("cmd"),
        CommandSpec {
            program,
            args,
            env,
            cwd,
            stdin: Stdin::Null,
            sandbox: Sandbox::Off,
            proxy: None,
            redact: Needles::none(),
        },
    )?;
    let child = Arc::new(child);
    let held = how.commands.hold(&child);
    let ran = run_held(&child, timeout, how.cancel.clone()).await;
    how.commands.drop_id(held);
    ran
}

async fn run_held(child: &Child, timeout: Duration, mut cancel: Cancel) -> Result<Ran, Refusal> {
    let Some(mut lines) = child.lines() else {
        return Err(Code::HelperUnsupported.into());
    };
    let read = async {
        let mut stdout = Vec::new();
        while let Some(item) = lines.next().await {
            if let Output::Line {
                stream: Stream::Stdout,
                bytes,
                cut,
            } = item
                && stdout.len() + bytes.len() < STDOUT_MAX
            {
                stdout.extend_from_slice(&bytes);
                if !cut {
                    stdout.push(b'\n');
                }
            }
        }
        let exit = child.wait().await;
        Ran {
            code: exit.code,
            stdout,
        }
    };
    let cause = tokio::select! {
        ran = tokio::time::timeout(timeout, read) => match ran {
            Ok(ran) => return Ok(ran),
            Err(_) => "runner",
        },
        () = cancel.cancelled() => "cancelled",
    };
    child.stop(StopMode::Kill).await;
    Err(Refusal::from(Code::HelperTimeout).with_cause(cause))
}

/// Makes `dir` (and its parents) with mode 0700 where the system has modes.
///
/// # Errors
///
/// `X_HELPER_PATH_REFUSED` when it cannot be made.
pub fn private_dir(dir: &Path) -> Result<(), Code> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir).map_err(|_| Code::HelperPathRefused)
}

/// A fresh, empty directory under `parent` for one command or one server.
///
/// # Errors
///
/// `X_HELPER_PATH_REFUSED` when it cannot be made.
pub fn fresh_dir(parent: &Path, kind: &str) -> Result<WorkDir, Code> {
    private_dir(parent)?;
    WorkDir::create(parent, &run_name(kind))
}
