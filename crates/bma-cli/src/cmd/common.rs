//! Shared by the daemon's commands: output, the layout, the daemon's socket, one enrolment's
//! keys and trust files. Not a command itself.

use std::io::Write;

use bma_daemon::Layout;
use bma_daemon::install::open_keys;
use bma_daemon::keystore::{self, KeyStore};
use bma_daemon::trust::Trust;
use bma_pairing::files::EnrolmentRecord;
use bma_types::Code;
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

/// False only when no daemon can be running: no socket, or nobody listening on it. A socket that
/// accepts and does not answer may be a busy or stuck daemon, so it counts as running and a
/// command that must not run beside one refuses (`ipc::ask_control`).
pub async fn daemon_running(env: &Env) -> bool {
    !matches!(
        bma_daemon::ipc::ask_control(&env.daemon_socket, "status").await,
        Err(bma_daemon::ipc::Unanswered::NotRunning)
    )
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
