//! From an offer to a program that is ready to be tried: downloaded, checked, unpacked beside the
//! installed one, and run once with nothing at stake. The installed program is not touched here.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use tokio::process::Command;

use crate::error::UpdateError;
use crate::record::{DOWNLOAD_LOCK, Ready};
use crate::source::Source;
use crate::updater::{Offer, Updater, beside};
use crate::verify::{file, sha256};

/// The largest program unpacked. The packed one is bounded by the manifest and by the broker.
const UNPACKED: u64 = 256 * 1024 * 1024;
/// How long the new program has for each of its two answers.
const ANSWER: Duration = Duration::from_secs(60);

impl Updater {
    /// Downloads and checks the program of `offer`, and leaves it beside the installed one.
    ///
    /// # Errors
    ///
    /// The helper is a package's or lies in a folder this user cannot write; the download failed or
    /// is not the file the manifest names; the program does not run here. Nothing stays then.
    pub async fn stage(&self, offer: &Offer) -> Result<Ready, UpdateError> {
        if self.package().is_some() {
            return Err(UpdateError::Packaged);
        }
        let _held = self.hold()?;
        let source =
            Source::new(&self.config.release, &self.config.net).map_err(UpdateError::Fetch)?;
        let packed = source.program(&offer.target).await;
        let packed = packed.map_err(UpdateError::Fetch)?;
        file(&offer.target, &packed)?;
        let program = unpack(&packed)?;
        let new = beside(&self.config.exe, "new");
        write_program(&new, &program)?;
        let fit = fit(&new, offer).await;
        if fit.is_err() {
            let _ = fs::remove_file(&new);
        }
        fit.map(|()| Ready {
            version: offer.version,
            sha256: sha256(&program),
        })
    }

    /// The place beside the installed program, for one at a time: who downloads, or who tries.
    pub(crate) fn hold(&self) -> Result<File, UpdateError> {
        let lock = File::create(self.config.state_dir.join(DOWNLOAD_LOCK))?;
        lock.try_lock().map_err(|_| UpdateError::Busy)?;
        Ok(lock)
    }
}

fn unpack(packed: &[u8]) -> Result<Vec<u8>, UpdateError> {
    let mut program = Vec::new();
    let mut reader = flate2::read::GzDecoder::new(packed).take(UNPACKED + 1);
    let read = reader.read_to_end(&mut program);
    if read.is_err() || program.len() as u64 > UNPACKED {
        return Err(UpdateError::Unfit("its file does not unpack"));
    }
    Ok(program)
}

fn write_program(new: &Path, program: &[u8]) -> Result<(), UpdateError> {
    let folder = new.parent().unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(folder)
        .map_err(|_| UpdateError::NotOurs(folder.display().to_string()))?;
    file.write_all(program)?;
    #[cfg(unix)]
    file.as_file()
        .set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
    file.as_file().sync_all()?;
    file.persist(new).map_err(io::Error::from)?;
    Ok(())
}

/// The new program says the version the manifest gave it (one that says another would be offered
/// again after every update), and passes its own test without the daemon.
async fn fit(new: &Path, offer: &Offer) -> Result<(), UpdateError> {
    let (status, said) = ask(new, &["version"]).await?;
    if !status.success() || said.trim() != format!("buffmyagent {}", offer.version) {
        return Err(UpdateError::Unfit("it does not say the version it should"));
    }
    let (status, _) = ask(new, &["self-test", "--without-daemon"]).await?;
    if !status.success() {
        return Err(UpdateError::Unfit("it did not pass its self-test here"));
    }
    Ok(())
}

async fn ask(program: &Path, args: &[&str]) -> Result<(ExitStatus, String), UpdateError> {
    let mut tries = 0;
    let child = loop {
        let mut command = Command::new(program);
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        match command.spawn() {
            // A program this process starts at this moment holds the file open for an instant.
            Err(error) if error.kind() == io::ErrorKind::ExecutableFileBusy && tries < 20 => {
                tries += 1;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(_) => return Err(UpdateError::Unfit("it does not start here")),
            Ok(child) => break child,
        }
    };
    let answer = tokio::time::timeout(ANSWER, child.wait_with_output()).await;
    let answer = answer.map_err(|_| UpdateError::Unfit("it does not answer"))??;
    let said = String::from_utf8_lossy(&answer.stdout).into_owned();
    Ok((answer.status, said))
}
