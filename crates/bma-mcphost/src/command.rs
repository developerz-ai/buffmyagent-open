//! One runner command (`npm ci`, `uv pip compile`, `docker pull`, `node --version`), run to its
//! end through `bma-proc`: its own session and group, the base environment, a daemon-made
//! directory. Its standard output is kept up to [`STDOUT_MAX`]; its standard error is dropped.

use std::ffi::OsString;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bma_broker::{Needles, Refusal};
use bma_proc::{
    ChildEnv, CommandSpec, Output, Program, Sandbox, Spawner, Stdin, StopMode, Stream, WorkDir,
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

/// Runs `program args` in `cwd` with `env`, for at most `timeout`.
///
/// # Errors
///
/// `X_HELPER_TIMEOUT` when it ran too long (it is killed with its group), the spawn's refusal.
pub async fn run(
    spawner: &Spawner,
    program: Program,
    args: Vec<OsString>,
    env: ChildEnv,
    cwd: WorkDir,
    timeout: Duration,
) -> Result<Ran, Refusal> {
    let child = spawner.spawn(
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
    match tokio::time::timeout(timeout, read).await {
        Ok(ran) => Ok(ran),
        Err(_) => {
            child.stop(StopMode::Kill).await;
            Err(Refusal::from(Code::HelperTimeout).with_cause("runner"))
        }
    }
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
