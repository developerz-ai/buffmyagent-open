//! The hardened child process runner the vendor CLIs (`op`, `bws`) run under.
//!
//! - The binary is an absolute path, found once by [`locate`] from a fixed list of install
//!   locations the caller passes in, and verified against a pinned major version.
//! - The child's environment is empty but for the token variable and `HOME`, a fresh directory
//!   created with mode 0700 under the caller's scratch directory and removed after. `PATH` is
//!   unset. The token travels only there, never in `argv`.
//! - Arguments are an array, never a shell string. Stdin is closed, so no prompt can wait.
//! - Stdout is captured up to a cap into a buffer zeroed on drop; stderr up to 4 KiB, handed to
//!   the caller's classifier and never echoed or logged.
//! - The child runs in a process group of its own; at the deadline the whole group is killed
//!   (anything the CLI started too), then the child is reaped. Every wait is bounded by the
//!   deadline ([`crate::child`]).
//!
//! Not on Windows yet: [`locate`] refuses there. Without a job object the deadline would end the CLI
//! and leave running what it started, and a CLI with no `SystemRoot` reaches no network.
//!
//! Residual: `std::process::Command` keeps its environment as `OsString`s, so the token is
//! copied into a buffer that is not zeroized when dropped, and the kernel copies it into the
//! child's environment, readable by the same user through `/proc/<pid>/environ` while the
//! child runs. The copy is made last, just before `spawn`, and the `Command` is dropped right
//! after, which bounds how long that heap copy lives; std offers no way to zero it.
//!
//! Nothing here logs.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bma_broker::SecretBytes;
use bma_types::Code;
use zeroize::Zeroizing;

use crate::child::collect;

/// The longest a vendor CLI may run when the caller's deadline is later.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
/// The stdout cap of a call that reads one value.
pub const STDOUT_CAP: usize = 64 * 1024;
/// The stderr cap. Stderr only ever becomes a `Code`.
pub const STDERR_CAP: usize = 4 * 1024;

static HOMES: AtomicU64 = AtomicU64::new(0);

/// A located, version-checked vendor CLI. `Debug` names the path and major only.
#[derive(Clone, Debug)]
pub struct Cli {
    path: PathBuf,
    major: u64,
    scratch: PathBuf,
}

impl Cli {
    /// The binary's absolute path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The major version it reported.
    #[must_use]
    pub fn major(&self) -> u64 {
        self.major
    }
}

/// Finds the first candidate that is an absolute path to a regular file (not writable by others,
/// on unix) and reports `major.x` to `--version`. `scratch` is where each call's `HOME` is made:
/// the caller's own directory, since a library reads no environment.
///
/// # Errors
///
/// `X_SECRET_SOURCE_UNAVAILABLE` when no candidate qualifies: the CLI is missing, or another
/// major version is installed. `X_HELPER_UNSUPPORTED` on Windows, where nothing is started.
pub fn locate(candidates: &[PathBuf], major: u64, scratch: &Path) -> Result<Cli, Code> {
    if cfg!(not(unix)) {
        return Err(Code::HelperUnsupported);
    }
    candidates
        .iter()
        .filter(|path| path.is_absolute() && is_trusted_file(path))
        .find_map(|path| {
            let cli = Cli {
                path: path.clone(),
                major,
                scratch: scratch.to_path_buf(),
            };
            let call = Call::new(
                vec!["--version".into()],
                STDOUT_CAP,
                Instant::now() + DEFAULT_TIMEOUT,
            );
            let out = cli.run(&call).ok().filter(|out| out.success)?;
            (version_major(&out.stdout) == Some(major)).then_some(cli)
        })
        .ok_or(Code::SecretSourceUnavailable)
}

/// The major of the last word of the first line: `2.30.0` (op), `bws 1.0.0` (bws).
fn version_major(stdout: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(stdout).ok()?;
    let word = text.lines().next()?.split_whitespace().last()?;
    word.trim_start_matches('v').split('.').next()?.parse().ok()
}

fn is_trusted_file(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|meta| {
        #[cfg(unix)]
        let shared = std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o002 != 0;
        #[cfg(not(unix))]
        let shared = false;
        meta.is_file() && !shared
    })
}

/// One invocation.
pub(crate) struct Call<'a> {
    pub args: Vec<OsString>,
    /// The variable name and the token, set only in the child's environment.
    pub token: Option<(&'static str, &'a SecretBytes)>,
    /// Files written under the fresh `HOME` before the child starts (relative path, contents).
    /// Configuration only, never a secret.
    pub home_files: Vec<(&'static str, String)>,
    pub stdout_cap: usize,
    pub deadline: Instant,
}

impl Call<'_> {
    pub(crate) fn new(args: Vec<OsString>, stdout_cap: usize, deadline: Instant) -> Self {
        Self {
            args,
            token: None,
            home_files: Vec::new(),
            stdout_cap,
            deadline: deadline.min(Instant::now() + DEFAULT_TIMEOUT),
        }
    }
}

/// A child that ran to its end within the deadline. No `Debug`: stdout may be a secret.
pub(crate) struct Finished {
    pub success: bool,
    pub stdout: Zeroizing<Vec<u8>>,
    pub stderr: Zeroizing<Vec<u8>>,
}

/// The fresh `HOME`, removed on drop.
struct Home(PathBuf);

impl Home {
    fn create(scratch: &Path) -> Result<Self, Code> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let name = format!(
            "bma-home-{}-{}-{nanos}",
            std::process::id(),
            HOMES.fetch_add(1, Ordering::Relaxed)
        );
        let path = scratch.join(name);
        #[cfg(unix)]
        let builder = {
            let mut builder = std::fs::DirBuilder::new();
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            builder
        };
        #[cfg(not(unix))]
        let builder = std::fs::DirBuilder::new();
        // `create`, not `create_all`: an existing path (or a planted link) is refused.
        builder
            .create(&path)
            .map_err(|_| Code::SecretSourceUnavailable)?;
        Ok(Self(path))
    }

    fn write(&self, relative: &str, contents: &str) -> Result<(), Code> {
        let path = self.0.join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|_| Code::SecretSourceUnavailable)?;
        }
        std::fs::write(path, contents).map_err(|_| Code::SecretSourceUnavailable)
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        // Best effort: the directory holds what the CLI wrote, and nothing of ours is secret.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Cli {
    /// Runs one call. A child still running at the deadline is killed and reaped.
    ///
    /// # Errors
    ///
    /// `X_SECRET_SOURCE_UNAVAILABLE`: the child could not start, ran past the deadline, was
    /// killed by a signal, or wrote more than a cap.
    #[allow(clippy::disallowed_methods)] // The token is set in the child's environment only.
    pub(crate) fn run(&self, call: &Call<'_>) -> Result<Finished, Code> {
        let home = Home::create(&self.scratch)?;
        for (relative, contents) in &call.home_files {
            home.write(relative, contents)?;
        }
        let mut command = Command::new(&self.path);
        command
            .args(&call.args)
            .env_clear()
            .env("HOME", &home.0)
            .current_dir(&home.0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut command, 0);
        // Last, right before `spawn`, and the `Command` is dropped right after: its copy of the
        // token is not zeroized (see the module comment), so it lives as briefly as it can.
        if let Some((name, token)) = call.token {
            let text =
                std::str::from_utf8(token.expose()).map_err(|_| Code::SecretFormatUnsupported)?;
            command.env(name, text);
        }
        let mut child = command.spawn().map_err(|_| Code::SecretSourceUnavailable)?;
        drop(command);
        let collected = collect(&mut child, call);
        drop(home);
        collected
    }
}

/// What follows the first `mark` in `said`. For stderr classifiers, which judge a statement at the
/// place the CLI makes it, never a word anywhere in the output.
pub(crate) fn after<'a>(said: &'a [u8], mark: &str) -> Option<&'a [u8]> {
    let mark = mark.as_bytes();
    let at = said
        .windows(mark.len().max(1))
        .position(|window| window == mark)?;
    said.get(at + mark.len()..)
}

#[cfg(unix)]
#[cfg(test)]
#[path = "subprocess_tests.rs"]
mod tests;

#[cfg(not(unix))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_vendor_cli_is_started_on_this_system() {
        let me = std::env::current_exe().unwrap();
        let refused = locate(&[me], 1, &std::env::temp_dir()).unwrap_err();
        assert_eq!(refused, Code::HelperUnsupported);
    }
}
