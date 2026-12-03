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
//! - The child is killed at the deadline and reaped. Every wait is bounded by the deadline.
//!
//! Nothing here logs.

use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bma_broker::SecretBytes;
use bma_types::Code;
use zeroize::{Zeroize, Zeroizing};

/// The longest a vendor CLI may run when the caller's deadline is later.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
/// The stdout cap of a call that reads one value.
pub const STDOUT_CAP: usize = 64 * 1024;
/// The stderr cap. Stderr only ever becomes a `Code`.
pub const STDERR_CAP: usize = 4 * 1024;

const POLL: Duration = Duration::from_millis(5);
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
/// major version is installed.
pub fn locate(candidates: &[PathBuf], major: u64, scratch: &Path) -> Result<Cli, Code> {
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
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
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

type Captured = (Zeroizing<Vec<u8>>, bool);

/// Reads up to `cap` bytes on its own thread; `true` when the stream ran past the cap (the pipe
/// is then dropped, so the child cannot block on it).
fn reader(mut from: impl Read + Send + 'static, cap: usize) -> Result<Receiver<Captured>, Code> {
    let (to, received) = mpsc::channel();
    thread::Builder::new()
        .name("bma-cli-reader".into())
        .spawn(move || {
            // Sized once so the buffer never moves and leaves a copy behind.
            let mut buffer = Zeroizing::new(Vec::with_capacity(cap.saturating_add(1)));
            let mut chunk = [0_u8; 8192];
            let mut over = false;
            while let Ok(n @ 1..) = from.read(&mut chunk) {
                let take = n.min(cap.saturating_add(1) - buffer.len());
                buffer.extend_from_slice(chunk.get(..take).unwrap_or_default());
                if buffer.len() > cap {
                    over = true;
                    break;
                }
            }
            chunk.zeroize();
            let _ = to.send((buffer, over));
        })
        .map_err(|_| Code::SecretSourceUnavailable)?;
    Ok(received)
}

/// A reader's bytes, by the deadline and within its cap.
fn received(from: &Receiver<Captured>, deadline: Instant) -> Result<Zeroizing<Vec<u8>>, Code> {
    let left = deadline.saturating_duration_since(Instant::now());
    match from.recv_timeout(left.max(POLL)) {
        Ok((bytes, false)) => Ok(bytes),
        _ => Err(Code::SecretSourceUnavailable),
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

fn collect(child: &mut Child, call: &Call<'_>) -> Result<Finished, Code> {
    let readers = match (child.stdout.take(), child.stderr.take()) {
        (Some(out), Some(err)) => reader(out, call.stdout_cap)
            .and_then(|out| Ok((out, reader(err, STDERR_CAP)?)))
            .and_then(|readers| Ok((readers, wait_until(child, call.deadline)?))),
        _ => Err(Code::SecretSourceUnavailable),
    };
    let Ok(((out, err), status)) = readers else {
        let _ = child.kill();
        let _ = child.wait();
        // The readers end when the pipes close; their buffers are zeroed when they drop.
        return Err(Code::SecretSourceUnavailable);
    };
    let finished = Finished {
        success: status.success(),
        stdout: received(&out, call.deadline)?,
        stderr: received(&err, call.deadline)?,
    };
    // A signal (no exit code) is never a clean answer.
    status
        .code()
        .map(|_| finished)
        .ok_or(Code::SecretSourceUnavailable)
}

fn wait_until(child: &mut Child, deadline: Instant) -> Result<std::process::ExitStatus, Code> {
    loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|_| Code::SecretSourceUnavailable)?
        {
            return Ok(status);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Code::SecretSourceUnavailable);
        }
        thread::sleep(left.min(POLL));
    }
}

/// True when `haystack` holds `needle`, ignoring ASCII case. For stderr classifiers.
pub(crate) fn mentions(haystack: &[u8], needle: &str) -> bool {
    let needle = needle.as_bytes();
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
}
