//! The daemon's one local socket: a Unix socket at `Env.daemon_socket` ([`default_socket`]), mode
//! 0600 in a 0700 directory, served only to a peer of the daemon's own user (`SO_PEERCRED`). A
//! command asks only there, and only a listener of its own user ([`ask_control`]).
//!
//! The first line decides what the connection is, read without consuming it:
//!
//! | First line | Served by |
//! |---|---|
//! | `{"run_handle": …}` (a shim in a headless run) | `bma_shim::run_mode::serve_run` with that run's forwarder |
//! | `{"cmd": "status" \| "doctor" \| "stop" \| "stop-all [--pause] [<slug>]" \| "resume [<slug>]"}` | one JSON line from [`ControlPlane`], then close. With `"state"` beside it ([`state_mark`]), only by the daemon of that state directory |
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
    /// Which state directory it serves ([`state_mark`]). A line for another one is refused.
    fn state(&self) -> Option<&str> {
        None
    }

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

pub use asking::{Unanswered, ask, ask_control, ask_own, in_a_run_blocking};
pub use place::{default_socket, state_mark};
#[cfg(unix)]
pub use unix::{MAX_SOCKET_PATH, bind, check_place, path_refusal, serve};

#[path = "ipc_asking.rs"]
mod asking;
#[path = "ipc_place.rs"]
mod place;

#[cfg(unix)]
#[path = "ipc_unix.rs"]
mod unix;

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
