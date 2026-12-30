//! The side of the socket that asks: one control line out, one JSON line back, and what no answer
//! means. Nothing is sent before the folder and the listener are this user's own: in a shared
//! temporary folder somebody else may have made both first.

use std::path::Path;

use bma_types::Code;
use serde_json::Value;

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
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    super::check_place(socket)?;
    let mut stream = match bma_shim::run_mode::dial(socket).await {
        Ok(stream) => stream,
        Err(error) => {
            return Err(match error.kind() {
                std::io::ErrorKind::NotFound
                | std::io::ErrorKind::ConnectionRefused
                // A path no socket can have (too long): nothing ever listened there.
                | std::io::ErrorKind::InvalidInput => Unanswered::NotRunning,
                std::io::ErrorKind::PermissionDenied => Unanswered::NotOurs,
                _ => Unanswered::Unconfirmed,
            });
        }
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

/// As [`ask_control`], of the daemon of `layout`'s state directory and no other. The usual socket is
/// one for each user, so another state directory's daemon may listen there, and would stop its own
/// runs. Each says in its `status` which one it serves. One from before that is ours while somebody
/// holds our lock: every version holds it.
///
/// # Errors
///
/// [`Unanswered`], [`Unanswered::Elsewhere`] told apart.
pub async fn ask_own(layout: &Layout, socket: &Path, cmd: &str) -> Result<Value, Unanswered> {
    let asked = async {
        let status = ask_control(socket, "status").await?;
        let ours = match status["state"].as_str() {
            Some(state) => state == super::state_mark(&layout.state_dir),
            None => layout.daemon_holds() != Some(false),
        };
        if !ours {
            return Err(Unanswered::NotRunning);
        }
        if cmd == "status" {
            return Ok(status);
        }
        ask_control(socket, cmd).await
    };
    asked.await.map_err(|why| why.or_elsewhere(layout))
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
            let asked = ask_control(socket, IN_A_RUN).await;
            let answer = asked.map_err(|why| why.or_elsewhere(layout))?;
            let inside = answer["in_run"].as_bool().filter(|_| answer["ok"] == true);
            if !inside.ok_or(Unanswered::Unconfirmed)? {
                ask_own(layout, socket, "status").await?;
                return Ok(false);
            }
            Ok(true)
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

/// Windows: not built.
///
/// # Errors
///
/// Always `X_HELPER_UNSUPPORTED`.
#[cfg(not(unix))]
pub async fn ask(_socket: &Path, _cmd: &str) -> Result<Value, Code> {
    Err(Code::HelperUnsupported)
}
