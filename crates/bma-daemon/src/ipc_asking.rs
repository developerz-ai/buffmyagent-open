//! The side of the socket that asks: one control line out, one JSON line back, and what no answer
//! means. Nothing is sent before the folder and the listener are this user's own: in a shared
//! temporary folder somebody else may have made both first.

use std::path::Path;

use bma_types::Code;
use serde_json::Value;
#[cfg(unix)]
use {serde_json::json, tokio::net::UnixStream};

#[cfg(unix)]
use super::IN_A_RUN;
use crate::state::Layout;

/// Why a control line got no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unanswered {
    /// No socket there, nobody listens on it, or no socket can be at that path. No daemon runs,
    /// unless one listens elsewhere ([`Unanswered::or_elsewhere`]).
    NotRunning,
    /// A daemon holds the state directory and does not listen at this socket: it was given another
    /// one, or it is starting or stopping.
    Elsewhere,
    /// The socket's folder, or who listens there, is not this user's alone: nothing was sent.
    NotOurs,
    /// A daemon may be running: the connect failed otherwise, or the line went out and no
    /// answer came back. What it did is not confirmed.
    Unconfirmed,
}

impl Unanswered {
    /// [`Unanswered::NotRunning`] says that nobody listens at one socket. Whether no daemon runs is
    /// what the lock of `layout`'s state directory says: each one holds it, whatever its version
    /// and its socket.
    #[must_use]
    pub fn or_elsewhere(self, layout: &Layout) -> Self {
        if self != Self::NotRunning {
            return self;
        }
        match layout.daemon_holds() {
            Some(false) => Self::NotRunning,
            Some(true) => Self::Elsewhere,
            None => Self::Unconfirmed,
        }
    }
}

/// Sends one control line to the daemon at `socket` and reads its one-line answer.
///
/// # Errors
///
/// `X_HELPER_OFFLINE` when no daemon answers.
#[cfg(unix)]
pub async fn ask(socket: &Path, cmd: &str) -> Result<Value, Code> {
    ask_control(socket, cmd)
        .await
        .map_err(|_| Code::HelperOffline)
}

/// As [`ask`], saying why there is no answer.
///
/// # Errors
///
/// [`Unanswered`].
#[cfg(unix)]
pub async fn ask_control(socket: &Path, cmd: &str) -> Result<Value, Unanswered> {
    answer(reach(socket).await?, &json!({ "cmd": cmd })).await
}

/// The longest answer read: a row for each enrolment is far below it.
#[cfg(unix)]
const MAX_ANSWER: u64 = 1024 * 1024;

/// A connection to who listens at `socket`, once the folder and the listener are this user's own.
#[cfg(unix)]
async fn reach(socket: &Path) -> Result<UnixStream, Unanswered> {
    use std::io::ErrorKind;
    super::check_place(socket)?;
    let dialled = bma_shim::run_mode::dial(socket).await;
    dialled.map_err(|error| match error.kind() {
        // A path no socket can have (too long) is `InvalidInput`: nothing ever listened there.
        ErrorKind::NotFound | ErrorKind::ConnectionRefused | ErrorKind::InvalidInput => {
            Unanswered::NotRunning
        }
        ErrorKind::PermissionDenied => Unanswered::NotOurs,
        _ => Unanswered::Unconfirmed,
    })
}

/// Sends `line` and reads the one line that answers it.
#[cfg(unix)]
async fn answer(mut stream: UnixStream, line: &Value) -> Result<Value, Unanswered> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    stream
        .write_all(format!("{line}\n").as_bytes())
        .await
        .map_err(|_| Unanswered::Unconfirmed)?;
    let mut answer = String::new();
    let mut reader = BufReader::new(stream.take(MAX_ANSWER));
    let read = reader.read_line(&mut answer);
    tokio::time::timeout(std::time::Duration::from_secs(10), read)
        .await
        .map_err(|_| Unanswered::Unconfirmed)?
        .map_err(|_| Unanswered::Unconfirmed)?;
    // One that does not end was cut, by the limit or by who sent it.
    let whole = answer.strip_suffix('\n').ok_or(Unanswered::Unconfirmed)?;
    serde_json::from_str(whole).map_err(|_| Unanswered::Unconfirmed)
}

/// As [`ask_control`], of the daemon of `layout`'s state directory and no other. The usual socket is
/// one for each user, so another state directory's daemon may listen there, and would stop its own
/// runs. Each says in its `status` which one it serves, and the line that follows names the one it
/// is for: whoever listens by then refuses another's.
///
/// One from before that says nothing, and refuses a line that does. It is asked what it runs while
/// somebody holds our lock, and to change something only when it is the one that holds it.
///
/// A daemon that runs and does not listen at `socket` may listen in the state directory: every
/// version does without `XDG_RUNTIME_DIR`, and an earlier one also where the path it was given is
/// short and the one it leads to is not.
///
/// # Errors
///
/// [`Unanswered`], [`Unanswered::Elsewhere`] told apart.
#[cfg(unix)]
pub async fn ask_own(layout: &Layout, socket: &Path, cmd: &str) -> Result<Value, Unanswered> {
    let told = ask_ours(layout, socket, cmd).await;
    if told != Err(Unanswered::Elsewhere) {
        return told;
    }
    match ask_ours(layout, &layout.state_dir.join("daemon.sock"), cmd).await {
        // Nor there: what is said is about the socket that was named.
        Err(Unanswered::NotRunning | Unanswered::NotOurs) => Err(Unanswered::Elsewhere),
        told => told,
    }
}

#[cfg(unix)]
async fn ask_ours(layout: &Layout, socket: &Path, cmd: &str) -> Result<Value, Unanswered> {
    let mark = super::state_mark(&layout.state_dir);
    let is_other = |answer: &Value| answer["state"].as_str().is_some_and(|state| state != mark);
    let asked = async {
        let status = ask_control(socket, "status").await?;
        let is_earlier = status["state"].as_str().is_none();
        if is_other(&status) || (is_earlier && layout.daemon_holds() == Some(false)) {
            return Err(Unanswered::NotRunning);
        }
        if cmd == "status" {
            return Ok(status);
        }
        let stream = reach(socket).await?;
        let line = if !is_earlier {
            json!({ "cmd": cmd, "state": mark })
        } else if cmd == "doctor" || is_ours(layout, socket, &stream) {
            json!({ "cmd": cmd })
        } else {
            return Err(Unanswered::NotRunning);
        };
        let answer = answer(stream, &line).await?;
        if is_other(&answer) {
            return Err(Unanswered::NotRunning);
        }
        Ok(answer)
    };
    asked.await.map_err(|why| why.or_elsewhere(layout))
}

/// Whether who listens at the other end of `stream` is the daemon of `layout`'s state directory,
/// without its word for it: it holds the lock. Where the system does not say who does (macOS), its
/// socket lies in that directory, the one place an earlier version listens at there unless somebody
/// names another. Without that a person could stop nothing between an update and the next start.
#[cfg(unix)]
fn is_ours(layout: &Layout, socket: &Path, stream: &UnixStream) -> bool {
    let listener = stream.peer_cred().ok().and_then(|peer| peer.pid());
    let holds = listener.and_then(|pid| layout.is_held_by(pid));
    holds.unwrap_or_else(|| {
        socket
            .parent()
            .is_some_and(|folder| super::state_mark(folder) == super::state_mark(&layout.state_dir))
    })
}

/// Whether the process asking is inside a helper run, as the daemon at `socket` sees it: inside is
/// inside, whichever state directory's it is, and outside is the word of `layout`'s own alone.
/// Blocking, for a confirmation: on a thread with a runtime of its own, since the caller may be
/// inside one.
///
/// # Errors
///
/// [`Unanswered`]; [`Unanswered::Unconfirmed`] also for an answer that does not say.
#[cfg(unix)]
pub fn in_a_run_blocking(layout: &Layout, socket: &Path) -> Result<bool, Unanswered> {
    let ask = || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| Unanswered::Unconfirmed)?;
        runtime.block_on(async {
            let said = |answer: Value| {
                let inside = answer["in_run"].as_bool().filter(|_| answer["ok"] == true);
                inside.ok_or(Unanswered::Unconfirmed)
            };
            match ask_control(socket, IN_A_RUN).await.and_then(said) {
                Ok(false) | Err(Unanswered::NotRunning) => {
                    said(ask_own(layout, socket, IN_A_RUN).await?)
                }
                told => told,
            }
        })
    };
    std::thread::scope(|scope| scope.spawn(ask).join()).unwrap_or(Err(Unanswered::Unconfirmed))
}

/// Windows: no daemon socket is built, so nothing proves the asker is outside a run.
///
/// # Errors
///
/// Always [`Unanswered::Unconfirmed`].
#[cfg(not(unix))]
pub fn in_a_run_blocking(_layout: &Layout, _socket: &Path) -> Result<bool, Unanswered> {
    Err(Unanswered::Unconfirmed)
}

/// Windows: not built. Nothing can tell whether a daemon runs, so the answer is never "nothing
/// runs".
///
/// # Errors
///
/// Always [`Unanswered::Unconfirmed`].
#[cfg(not(unix))]
pub async fn ask_control(_socket: &Path, _cmd: &str) -> Result<Value, Unanswered> {
    Err(Unanswered::Unconfirmed)
}

/// Windows: not built, as [`ask_control`].
///
/// # Errors
///
/// Always [`Unanswered::Unconfirmed`].
#[cfg(not(unix))]
pub async fn ask_own(_layout: &Layout, socket: &Path, cmd: &str) -> Result<Value, Unanswered> {
    ask_control(socket, cmd).await
}

/// Windows: not built.
///
/// # Errors
///
/// Always `X_HELPER_UNSUPPORTED`.
#[cfg(not(unix))]
pub async fn ask(_socket: &Path, _cmd: &str) -> Result<Value, Code> {
    Err(Code::HelperUnsupported)
}
