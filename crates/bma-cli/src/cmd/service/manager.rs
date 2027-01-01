//! What the system's own service manager is told. One function for each step, and in it one line for
//! each system.

use std::io::{self, Write as _};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use tempfile::NamedTempFile;
use tokio::process::Command;
use tokio::time::{Instant, sleep};

use super::definition::{self, Place};

const UNIT: &str = "buffmyagent.service";
const AGENT: &str = "com.buffmyagent.helper";
const TASK: &str = "BuffMyAgent";
/// How long launchd may take to let go of the agent: it kills a helper that has not ended after 45 s.
const UNLOADED: Duration = Duration::from_secs(50);

/// Defines the service and has it start at sign-in. One that is there is replaced, and stays as it was
/// when this fails: with a full disk, or a manager that does not take the new one.
pub(super) async fn install(place: &Place) -> Result<(), String> {
    if cfg!(windows) {
        let file = with(NamedTempFile::new(), &definition::task(place));
        let file = file.map_err(|error| error.to_string())?;
        let xml = file.path().display().to_string();
        return tell("schtasks", &["/Create", "/TN", TASK, "/XML", &xml, "/F"]).await;
    }
    let file = place.folder.join(file_name());
    let text = if cfg!(target_os = "macos") {
        definition::agent(place)
    } else {
        definition::unit(place)
    };
    let written = |error: io::Error| format!("{} could not be written: {error}", file.display());
    std::fs::create_dir_all(&place.folder).map_err(written)?;
    // A whole copy lies ready before anything changes: putting it back takes no room on the disk.
    let before = match std::fs::read(&file) {
        Ok(before) => Some(beside(&place.folder, &before).map_err(written)?),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(written(error)),
    };
    let new = beside(&place.folder, text.as_bytes()).map_err(written)?;
    new.persist(&file).map_err(|error| written(error.error))?;
    let Err(why) = take(&file).await else {
        return Ok(());
    };
    match before {
        Some(before) => {
            before
                .persist(&file)
                .map_err(|error| written(error.error))?;
            let _ = take(&file).await;
        }
        // A definition nobody took is not left behind.
        None => {
            let _ = std::fs::remove_file(&file);
        }
    }
    Err(why)
}

/// A file in `folder` with `text` in it, gone again unless it is given a name.
fn beside(folder: &Path, text: &[u8]) -> io::Result<NamedTempFile> {
    with(NamedTempFile::new_in(folder), text)
}

fn with(file: io::Result<NamedTempFile>, text: &[u8]) -> io::Result<NamedTempFile> {
    let mut file = file?;
    file.write_all(text)?;
    file.as_file().sync_all()?;
    Ok(file)
}

/// Has the manager read the definition in `file`.
async fn take(file: &Path) -> Result<(), String> {
    if cfg!(target_os = "macos") {
        unload().await;
        let file = file.display().to_string();
        return tell("launchctl", &["bootstrap", &domain(), &file]).await;
    }
    tell("systemctl", &["--user", "daemon-reload"]).await?;
    tell("systemctl", &["--user", "enable", UNIT]).await
}

/// Takes the agent out of launchd, which has it until then whatever becomes of the file. There may be
/// none. launchd answers before the helper has ended, and refuses a definition of the same name for as
/// long as that one is there.
async fn unload() {
    let _ = tell("launchctl", &["bootout", &agent()]).await;
    let until = Instant::now() + UNLOADED;
    while tell("launchctl", &["print", &agent()]).await.is_ok() && Instant::now() < until {
        sleep(Duration::from_millis(200)).await;
    }
}

/// Starts the service, which does not run.
pub(super) async fn start() -> Result<(), String> {
    if cfg!(windows) {
        tell("schtasks", &["/Run", "/TN", TASK]).await
    } else if cfg!(target_os = "macos") {
        tell("launchctl", &["kickstart", &agent()]).await
    } else {
        // It may have failed too often a while ago: that is over once a person starts it.
        let _ = tell("systemctl", &["--user", "reset-failed", UNIT]).await;
        tell("systemctl", &["--user", "start", UNIT]).await
    }
}

/// Stops the service. The helper may still be ending its work when this returns.
pub(super) async fn stop() -> Result<(), String> {
    if cfg!(windows) {
        tell("schtasks", &["/End", "/TN", TASK]).await
    } else if cfg!(target_os = "macos") {
        tell("launchctl", &["kill", "SIGTERM", &agent()]).await
    } else {
        tell("systemctl", &["--user", "stop", UNIT]).await
    }
}

/// Removes the service, which was stopped.
pub(super) async fn uninstall(place: &Place) -> Result<(), String> {
    if cfg!(windows) {
        return tell("schtasks", &["/Delete", "/TN", TASK, "/F"]).await;
    }
    if cfg!(target_os = "macos") {
        unload().await;
    } else {
        tell("systemctl", &["--user", "disable", UNIT]).await?;
    }
    let file = place.folder.join(file_name());
    std::fs::remove_file(&file)
        .map_err(|error| format!("{} could not be removed: {error}", file.display()))?;
    if cfg!(target_os = "macos") {
        return Ok(());
    }
    tell("systemctl", &["--user", "daemon-reload"]).await
}

/// Whether the service is defined.
pub(super) fn installed(place: &Place) -> bool {
    if cfg!(windows) {
        return has_task();
    }
    place.folder.join(file_name()).is_file()
}

/// Whether the Task Scheduler has the task.
pub(super) fn has_task() -> bool {
    std::process::Command::new("schtasks")
        .args(["/Query", "/TN", TASK])
        .stdin(Stdio::null())
        .output()
        .is_ok_and(|ran| ran.status.success())
}

/// The name of the definition.
pub(super) fn file_name() -> String {
    if cfg!(target_os = "macos") {
        format!("{AGENT}.plist")
    } else {
        UNIT.to_owned()
    }
}

/// The person's own services, in launchd's words.
fn domain() -> String {
    #[cfg(unix)]
    let user = rustix::process::getuid().as_raw();
    #[cfg(not(unix))]
    let user = 0;
    format!("gui/{user}")
}

fn agent() -> String {
    format!("{}/{AGENT}", domain())
}

/// Runs `program` and passes on what it says when it refuses.
async fn tell(program: &str, args: &[&str]) -> Result<(), String> {
    let ran = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|_| {
            format!("this system has no {program}, so the helper cannot be a service here")
        })?;
    if ran.status.success() {
        return Ok(());
    }
    let said = String::from_utf8_lossy(&[ran.stderr, ran.stdout].concat())
        .trim()
        .to_owned();
    Err(format!("`{program} {}` refused: {said}", args.join(" ")))
}
