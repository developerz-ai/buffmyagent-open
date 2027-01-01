//! The new program is tried before it takes the installed one's place.
//!
//! The old program is started by the service, finds a new one ready and, before it opens anything,
//! runs it as `run --trial` from where it lies. The new one is the whole helper: it takes the keys,
//! dials, and says [`ONLINE`] once a tunnel is up. Only then is it renamed over the old one, and the
//! service starts it for good. So there is nothing to roll back: whatever the new program does, and
//! wherever the machine loses its power, the program at the installed path is one that worked.
//! Nobody downloads meanwhile, and what is put in place is what was tried: its hash is looked at again
//! right before the rename.
//!
//! | Cut off | At the installed path | Next |
//! |---|---|---|
//! | during the download | the old one | downloaded again |
//! | after it is ready | the old one | tried at the next start |
//! | during the trial | the old one | not tried again by itself (one that ended and did not connect is, after some days) |
//! | after the rename | the new one, which connected | started |
//!
//! On Windows a program that runs cannot be written over, so the old one is renamed aside first.
//! Between those two renames the installed path is empty, and the old program lies beside it.
//!
//! What a new version must keep, because an old one relies on it: `version`,
//! `self-test --without-daemon`, and `run --trial`, which prints the line [`ONLINE`] and stops when
//! its standard input closes.

use std::fs;
use std::io;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

use crate::error::UpdateError;
use crate::record::{Ready, Tried};
use crate::updater::{Updater, beside, now};
use crate::verify::sha256;
use crate::version::Version;

/// The line of `run --trial` that says a tunnel is up.
pub const ONLINE: &str = "online";

/// How long the new program has to stop after its trial: a helper lets its requests end first.
const STOP: Duration = Duration::from_secs(40);
/// The same for one that never connected: nobody asked it for anything.
const STOP_UNUSED: Duration = Duration::from_secs(5);

/// How a trial ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// It connected and is installed: this process should end, so that the service starts it.
    Installed(Version),
    /// It did not connect. The old program is where it was.
    NotOnline(Version),
}

impl Updater {
    /// Tries the program that is ready, if one is. Call it with no daemon running on this state
    /// directory.
    ///
    /// # Errors
    ///
    /// The disk refused.
    pub async fn try_ready(&self) -> Result<Option<Outcome>, UpdateError> {
        // Somebody is writing the new program at this moment, or nothing was ever kept here.
        let _held = match self.hold() {
            Err(UpdateError::Busy) => return Ok(None),
            Err(UpdateError::Disk(why)) if why.kind() == io::ErrorKind::NotFound => {
                return Ok(None);
            }
            held => held?,
        };
        let new = beside(&self.config.exe, "new");
        let record = self.records.read()?;
        // The install script may have put a later one in place since this was downloaded.
        let fits = |ready: &Ready| {
            ready.version > self.config.current && is_whole(&new, &ready.sha256).is_ok()
        };
        let Some(ready) = record.ready.filter(fits) else {
            self.tidy(&new)?;
            return Ok(None);
        };
        // Written before it starts: a program that takes the machine down with it is not started
        // again at the next start, and the next.
        let version = ready.version;
        self.note(Some(Tried {
            version,
            ended: false,
            at: now(),
        }))?;
        let online = online(&new, self.config.times.connect).await;
        if online {
            swap(&new, &self.config.exe, &ready.sha256)?;
            self.note(None)?;
            tracing::info!(%version, "the new version connected and is installed");
            return Ok(Some(Outcome::Installed(version)));
        }
        self.note(Some(Tried {
            version,
            ended: true,
            at: now(),
        }))?;
        let _ = fs::remove_file(&new);
        tracing::warn!(%version, "the new version did not connect: the installed one goes on");
        Ok(Some(Outcome::NotOnline(version)))
    }

    /// Puts `ready` in place without a trial: no daemon runs, so there is no connection to compare
    /// with.
    ///
    /// # Errors
    ///
    /// Another program lies in its place now, or the disk refused.
    pub fn install_untried(&self, ready: &Ready) -> Result<(), UpdateError> {
        let _held = self.hold()?;
        let new = beside(&self.config.exe, "new");
        swap(&new, &self.config.exe, &ready.sha256)?;
        self.note(None)
    }

    /// Whether the installed program is the one that was `ready`.
    #[must_use]
    pub fn installed(&self, ready: &Ready) -> bool {
        is_whole(&self.config.exe, &ready.sha256).is_ok()
    }

    /// How long a new version has to connect.
    #[must_use]
    pub const fn patience(&self) -> Duration {
        self.config.times.connect
    }

    fn note(&self, tried: Option<Tried>) -> Result<(), UpdateError> {
        self.records.change(|record| {
            record.ready = None;
            record.tried = tried;
        })?;
        Ok(())
    }

    /// Removes what an update that was cut off left.
    fn tidy(&self, new: &Path) -> Result<(), UpdateError> {
        if self.records.read()?.ready.is_some() {
            self.records.change(|record| record.ready = None)?;
        }
        for left in [new, &beside(&self.config.exe, "old")] {
            let _ = fs::remove_file(left);
        }
        Ok(())
    }
}

/// Runs `new` as the helper until it says it is online, at most `wait`, and stops it.
async fn online(new: &Path, wait: Duration) -> bool {
    let started = Command::new(new)
        .args(["run", "--trial"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn();
    let Ok(mut child) = started else {
        return false;
    };
    let said = tokio::time::timeout(wait, says_online(&mut child)).await;
    let online = said.unwrap_or(false);
    // Its standard input closes: it lets its requests end, frees the state directory and stops.
    drop(child.stdin.take());
    let stop = if online { STOP } else { STOP_UNUSED };
    if tokio::time::timeout(stop, child.wait()).await.is_err() {
        let _ = child.kill().await;
    }
    online
}

/// Whether the child says [`ONLINE`] before it ends.
async fn says_online(child: &mut Child) -> bool {
    let Some(stdout) = child.stdout.take() else {
        return false;
    };
    let mut lines = BufReader::new(stdout).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        if line == ONLINE {
            return true;
        }
    }
    false
}

/// Refuses a file whose hash is not `sha`.
fn is_whole(file: &Path, sha: &str) -> Result<(), UpdateError> {
    if sha256(&fs::read(file)?) == sha {
        return Ok(());
    }
    Err(UpdateError::Unfit("another file is in its place now"))
}

/// Puts `new`, whose hash is `sha`, at `exe`.
fn swap(new: &Path, exe: &Path, sha: &str) -> Result<(), UpdateError> {
    is_whole(new, sha)?;
    if cfg!(windows) {
        let old = beside(exe, "old");
        match fs::remove_file(&old) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error.into()),
            _ => {}
        }
        fs::rename(exe, &old)?;
        fs::rename(new, exe).inspect_err(|_| {
            let _ = fs::rename(&old, exe);
        })?;
        return Ok(());
    }
    Ok(fs::rename(new, exe)?)
}
