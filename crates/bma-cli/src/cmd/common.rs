//! Shared by the daemon's commands: output, the layout, the daemon's socket, one enrolment's
//! keys and trust files. Not a command itself.

use std::io::Write;

use bma_daemon::Layout;
use bma_daemon::install::open_keys;
use bma_daemon::ipc::{Unanswered, ask_own};
use bma_daemon::keystore::{self, KeyStore};
use bma_daemon::trust::Trust;
use bma_pairing::files::EnrolmentRecord;
use bma_types::Code;
use serde_json::Value;
use std::sync::Arc;

use crate::cmd::printable::{printable_lines, say};
use crate::{Env, exit};

/// One line on stdout: the answer a person or a script reads, made printable (its fields come
/// from files and the cloud).
pub fn out(text: &str) {
    let mut stdout = std::io::stdout().lock();
    let _ = writeln!(stdout, "{}", printable_lines(text));
}

/// The layout of `env`.
#[must_use]
pub fn layout(env: &Env) -> Layout {
    Layout::new(&env.config_dir, &env.state_dir)
}

/// The exit status of a refusal, said on stderr with its code.
pub fn refused(what: &str, code: Code) -> i32 {
    say(&format!("buffmyagent: {what} ({code})"));
    exit::REFUSED
}

/// Asks the daemon one control line. Every command asks through here, so none calls a daemon "not
/// running" that listens at another socket, and none stops the runs of another state directory.
///
/// # Errors
///
/// [`Unanswered`].
pub async fn ask_daemon(env: &Env, cmd: &str) -> Result<Value, Unanswered> {
    ask_own(&layout(env), &env.daemon_socket, cmd).await
}

/// What a person reads when the daemon did not answer, and what to do.
#[must_use]
pub fn unanswered(env: &Env, why: Unanswered) -> String {
    let socket = env.daemon_socket.display();
    match why {
        Unanswered::NotRunning => {
            "the helper daemon is not running: start it with `buffmyagent service start`, or by \
             hand with `buffmyagent run`"
                .to_owned()
        }
        Unanswered::Elsewhere => format!(
            "a helper daemon runs on {} and does not listen at {socket}: it is starting or \
             stopping, it was started with another BMA_DAEMON_SOCKET or XDG_RUNTIME_DIR, or it is \
             too old to say what it serves. Set them as they were then, or stop it where it runs",
            env.state_dir.display()
        ),
        Unanswered::NotOurs => format!(
            "the helper daemon was not asked: {}",
            refusal(env).unwrap_or_else(|| format!("another user's program listens at {socket}"))
        ),
        Unanswered::Unconfirmed => {
            "the helper daemon did not answer: whether it runs and what it did is not confirmed"
                .to_owned()
        }
    }
}

#[cfg(unix)]
fn refusal(env: &Env) -> Option<String> {
    bma_daemon::ipc::path_refusal(&env.daemon_socket)
}

#[cfg(not(unix))]
fn refusal(_env: &Env) -> Option<String> {
    None
}

/// False only when no daemon can be running: nobody listens at the socket and nobody holds the
/// state directory. A socket that accepts and does not answer may be a busy or stuck daemon, so it
/// counts as running and a command that must not run beside one refuses.
pub async fn daemon_running(env: &Env) -> bool {
    !matches!(ask_daemon(env, "status").await, Err(Unanswered::NotRunning))
}

/// The keystore the daemon reads, opened off the async threads.
///
/// # Errors
///
/// `X_HELPER_KEYSTORE_UNAVAILABLE`.
pub async fn keystore(env: &Env) -> Result<Arc<dyn KeyStore>, Code> {
    let dir = env.config_dir.clone();
    tokio::task::spawn_blocking(move || keystore::open(&dir))
        .await
        .map_err(|_| Code::HelperKeystoreUnavailable)?
}

/// The enrolment `given` names, or the only one there is.
///
/// # Errors
///
/// `X_HELPER_ENROLMENT_INVALID` when none matches or several do and none was named.
pub fn pick_org(env: &Env, given: Option<&str>) -> Result<String, Code> {
    let enrolled = layout(env).enrolled()?;
    match given {
        Some(slug) if enrolled.iter().any(|s| s == slug) => Ok(slug.to_owned()),
        Some(_) => Err(Code::HelperEnrolmentInvalid),
        None if enrolled.len() == 1 => Ok(enrolled[0].clone()),
        None => Err(Code::HelperEnrolmentInvalid),
    }
}

/// The trust files of `slug`, with the daemon stopped (it holds the ledger while it runs).
///
/// # Errors
///
/// `X_HELPER_BUSY` while the daemon runs; the keystore's or the files' refusal.
pub async fn trust(env: &Env, slug: &str) -> Result<(Trust, EnrolmentRecord), Code> {
    if daemon_running(env).await {
        return Err(Code::HelperBusy);
    }
    let store = keystore(env).await?;
    let (layout, slug) = (layout(env), slug.to_owned());
    tokio::task::spawn_blocking(move || {
        let (dirs, keys) = open_keys(&layout, &slug, store.as_ref())?;
        let trust = Trust::open(&dirs.enrolment, keys.filemac)?;
        let record = trust.record()?;
        Ok((trust, record))
    })
    .await
    .map_err(|_| Code::HelperBusy)?
}

/// `--org <slug>` from `args`, and the rest.
#[must_use]
pub fn org_flag<'a>(args: &'a [&'a str]) -> (Option<&'a str>, Vec<&'a str>) {
    let mut org = None;
    let mut rest = Vec::new();
    let mut words = args.iter();
    while let Some(word) = words.next() {
        if *word == "--org" {
            org = words.next().copied();
        } else {
            rest.push(*word);
        }
    }
    (org, rest)
}
