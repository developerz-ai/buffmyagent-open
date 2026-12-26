//! One runner command (`npm ci`, `uv pip compile`, `docker pull`, `node --version`), run to its
//! end through `bma-proc`: its own session and group, the base environment, a daemon-made
//! directory. Its standard output is kept up to [`STDOUT_MAX`], its standard error up to
//! [`STDERR_MAX`]: a runner says there why it failed. Neither is logged or sent.
//!
//! A command ends at its timeout or at the request's `Cancel` (its group is killed), and while it
//! runs it is held in the enrolment's [`Commands`] with its request's [`Tag`], so a kill of its
//! scope stops it and counts it (also when the kill's cancel got there first).

use std::ffi::OsString;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

pub use crate::commands::{Commands, Tag};
use bma_broker::{Needles, Refusal};
use bma_capability::Cancel;
use bma_proc::{
    Child, ChildEnv, CommandSpec, Output, Program, Sandbox, Spawner, Stdin, StopMode, Stream,
    WorkDir,
};
use bma_types::Code;

/// The most standard output a runner command may print that is kept.
pub const STDOUT_MAX: usize = 4 * 1024 * 1024;
/// The most standard error that is kept.
pub const STDERR_MAX: usize = 64 * 1024;

/// How a command ended.
#[derive(Debug)]
pub struct Ran {
    /// Its exit status, when it exited.
    pub code: Option<i32>,
    /// Its standard output, cut at [`STDOUT_MAX`].
    pub stdout: Vec<u8>,
    /// Its standard error, cut at [`STDERR_MAX`].
    pub stderr: Vec<u8>,
}

impl Ran {
    /// True for exit status 0.
    #[must_use]
    pub fn ok(&self) -> bool {
        self.code == Some(0)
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
    /// The project and run of the request, for a scoped kill.
    pub tag: Tag,
    /// What it starts under. A command that runs nothing of a package starts as the person's own.
    pub sandbox: Sandbox,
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
            sandbox: how.sandbox.clone(),
            proxy: None,
            redact: Needles::none(),
        },
    )?;
    let child = Arc::new(child);
    let held = how.commands.hold(&child, how.tag.clone());
    let ran = run_held(how, &child, timeout).await;
    how.commands.drop_id(held);
    ran
}

async fn run_held(how: &How<'_>, child: &Child, timeout: Duration) -> Result<Ran, Refusal> {
    let mut cancel = how.cancel.clone();
    let Some(mut lines) = child.lines() else {
        return Err(Code::HelperUnsupported.into());
    };
    let read = async {
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        while let Some(item) = lines.next().await {
            let Output::Line { stream, bytes, cut } = item else {
                continue;
            };
            let (text, most) = match stream {
                Stream::Stdout => (&mut stdout, STDOUT_MAX),
                Stream::Stderr => (&mut stderr, STDERR_MAX),
            };
            if text.len() + bytes.len() < most {
                text.extend_from_slice(&bytes);
                if !cut {
                    text.push(b'\n');
                }
            }
        }
        let exit = child.wait().await;
        Ran {
            code: exit.code,
            stdout,
            stderr,
        }
    };
    let cause = tokio::select! {
        ran = tokio::time::timeout(timeout, read) => match ran {
            Ok(ran) => return Ok(ran),
            Err(_) => "runner",
        },
        () = cancel.cancelled() => "cancelled",
    };
    let stopped = child.stop(StopMode::Kill).await;
    if cause == "cancelled" {
        // A kill cancelled its request: its own count includes this stop.
        how.commands.cancelled(how.tag.clone(), stopped);
    }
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
