//! The daemon's one local socket: a Unix socket at `Env.daemon_socket`, mode 0600 in a 0700
//! directory, served only to a peer of the daemon's own user (`SO_PEERCRED`).
//!
//! The first line decides what the connection is, read without consuming it:
//!
//! | First line | Served by |
//! |---|---|
//! | `{"run_handle": …}` (a shim in a headless run) | `bma_shim::run_mode::serve_run` with that run's forwarder |
//! | `{"cmd": "status" \| "doctor" \| "stop" \| "stop-all [--pause] [<slug>]" \| "resume [<slug>]"}` | one JSON line from [`ControlPlane`], then close |
//! | anything else, nothing within 5 s, another user | closed |
//!
//! The daemon binds no TCP or UDP listener. On Windows the spec's named pipe with an owner-only
//! ACL is not built (no safe API for its security descriptor here): the socket is
//! `X_HELPER_UNSUPPORTED` there and `status` reads the config directory only.

use bma_shim::Peer;
use bma_types::Code;

/// The longest control line read.
pub const MAX_LINE: usize = 512;

/// What the socket answers to a control line.
pub trait ControlPlane: Send + Sync + 'static {
    /// The one JSON line answering `cmd`.
    fn answer(&self, cmd: &str) -> serde_json::Value;

    /// The answer to a `cmd` that has to wait on work (`stop-all`): `None` when `cmd` is not one,
    /// and [`ControlPlane::answer`] answers it.
    fn answer_async<'a>(
        &'a self,
        cmd: &'a str,
    ) -> Option<bma_capability::BoxFuture<'a, serde_json::Value>> {
        let _ = cmd;
        None
    }

    /// Runs once the answer to `cmd` was written (a `stop` takes effect only then, so the
    /// asker reads its answer before the socket goes away).
    fn after(&self, cmd: &str) {
        let _ = cmd;
    }
}

/// What the first bytes on the socket say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opening {
    /// A shim's run handshake.
    Run,
    /// A control line.
    Control,
    /// Neither: close.
    Unknown,
    /// Not enough bytes yet to tell.
    Short,
}

/// Reads the opening of a connection from its first bytes.
#[must_use]
pub fn opening(head: &[u8]) -> Opening {
    const RUN: &[u8] = br#"{"run_handle""#;
    const CONTROL: &[u8] = br#"{"cmd""#;
    for (prefix, kind) in [(RUN, Opening::Run), (CONTROL, Opening::Control)] {
        let n = head.len().min(prefix.len());
        if head[..n] == prefix[..n] {
            return if n == prefix.len() {
                kind
            } else {
                Opening::Short
            };
        }
    }
    Opening::Unknown
}

/// Admits a peer of `owner` only.
///
/// # Errors
///
/// `X_HELPER_RUN_HANDLE_REFUSED` for another user.
pub fn admit_peer(peer: Peer, owner: u32) -> Result<(), Code> {
    if peer.uid == owner {
        Ok(())
    } else {
        tracing::warn!("a process of another user reached the daemon's socket: refused");
        Err(Code::HelperRunHandleRefused)
    }
}

#[cfg(unix)]
pub use unix::{MAX_SOCKET_PATH, bind, path_refusal, serve};

#[cfg(unix)]
#[path = "ipc_unix.rs"]
mod unix;

/// Sends one control line to the daemon at `socket` and reads its one-line answer.
///
/// # Errors
///
/// `X_HELPER_OFFLINE` when no daemon answers.
#[cfg(unix)]
pub async fn ask(socket: &std::path::Path, cmd: &str) -> Result<serde_json::Value, Code> {
    ask_control(socket, cmd)
        .await
        .map_err(|_| Code::HelperOffline)
}

/// The control line a command sends before it widens what the helper may do: the daemon answers
/// `{ "ok": true, "in_run": <bool> }` from the asking process's session (`SO_PEERCRED`) against
/// the sessions of the runs it holds.
pub const IN_A_RUN: &str = "am-i-in-a-run";

/// A control line that widens what may run (`resume` lifts a kill's pause): refused when the
/// asker is inside a run.
#[must_use]
pub fn widens(cmd: &str) -> bool {
    cmd.split_whitespace().next() == Some("resume")
}

/// The daemon's own answer to `cmd` from a peer that is (`inside`) or is not in a run it holds:
/// [`IN_A_RUN`], or a refusal of a line that [`widens`] from inside. `None`: the control plane
/// answers.
#[must_use]
pub fn peer_answer(cmd: &str, inside: bool) -> Option<serde_json::Value> {
    if cmd == IN_A_RUN {
        return Some(serde_json::json!({ "ok": true, "in_run": inside }));
    }
    (inside && widens(cmd)).then(|| {
        tracing::warn!("a process inside a helper run asked to resume: refused");
        serde_json::json!({ "ok": false, "code": Code::HelperApprovalRefused.as_str() })
    })
}

/// Whether the process asking is inside a helper run, as the daemon at `socket` sees it.
/// `Some(false)` when no daemon runs (no run can either); `None` when it could not be told (a
/// daemon that did not answer, or answered something else). Blocking, for a confirmation.
#[cfg(unix)]
#[must_use]
pub fn in_a_run_blocking(socket: &std::path::Path) -> Option<bool> {
    use std::io::{BufRead, BufReader, Write};
    let mut stream = match std::os::unix::net::UnixStream::connect(socket) {
        Ok(stream) => stream,
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound
                    | std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::InvalidInput
            ) =>
        {
            return Some(false);
        }
        Err(_) => return None,
    };
    let wait = Some(std::time::Duration::from_secs(10));
    stream.set_read_timeout(wait).ok()?;
    stream.set_write_timeout(wait).ok()?;
    let line = serde_json::json!({ "cmd": IN_A_RUN }).to_string();
    stream.write_all(format!("{line}\n").as_bytes()).ok()?;
    let mut answer = String::new();
    BufReader::new(stream).read_line(&mut answer).ok()?;
    let answer: serde_json::Value = serde_json::from_str(&answer).ok()?;
    (answer["ok"] == true).then(|| answer["in_run"].as_bool())?
}

/// Windows: no daemon socket is built, so nothing proves the asker is outside a run.
#[cfg(not(unix))]
#[must_use]
pub fn in_a_run_blocking(_socket: &std::path::Path) -> Option<bool> {
    None
}

/// Why a control line got no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unanswered {
    /// No socket there, nobody listens on it, or no socket can be at that path: the daemon is
    /// not running.
    NotRunning,
    /// A daemon may be running: the connect failed otherwise, or the line went out and no
    /// answer came back. What it did is not confirmed.
    Unconfirmed,
}

/// As [`ask`], telling a daemon that is down from one that did not answer.
///
/// # Errors
///
/// [`Unanswered`].
#[cfg(unix)]
pub async fn ask_control(
    socket: &std::path::Path,
    cmd: &str,
) -> Result<serde_json::Value, Unanswered> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let mut stream = match tokio::net::UnixStream::connect(socket).await {
        Ok(stream) => stream,
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound
                    | std::io::ErrorKind::ConnectionRefused
                    // A path no socket can have (too long): nothing ever listened there.
                    | std::io::ErrorKind::InvalidInput
            ) =>
        {
            return Err(Unanswered::NotRunning);
        }
        Err(_) => return Err(Unanswered::Unconfirmed),
    };
    let line = serde_json::json!({ "cmd": cmd }).to_string();
    stream
        .write_all(format!("{line}\n").as_bytes())
        .await
        .map_err(|_| Unanswered::Unconfirmed)?;
    let mut answer = String::new();
    let mut reader = BufReader::new(stream);
    let read = reader.read_line(&mut answer);
    tokio::time::timeout(std::time::Duration::from_secs(10), read)
        .await
        .map_err(|_| Unanswered::Unconfirmed)?
        .map_err(|_| Unanswered::Unconfirmed)?;
    serde_json::from_str(&answer).map_err(|_| Unanswered::Unconfirmed)
}

/// Windows: not built. Nothing can tell whether a daemon runs, so the answer is never "nothing
/// runs".
///
/// # Errors
///
/// Always [`Unanswered::Unconfirmed`].
#[cfg(not(unix))]
pub async fn ask_control(
    _socket: &std::path::Path,
    _cmd: &str,
) -> Result<serde_json::Value, Unanswered> {
    Err(Unanswered::Unconfirmed)
}

/// Windows: not built.
///
/// # Errors
///
/// Always `X_HELPER_UNSUPPORTED`.
#[cfg(not(unix))]
pub async fn ask(_socket: &std::path::Path, _cmd: &str) -> Result<serde_json::Value, Code> {
    Err(Code::HelperUnsupported)
}
