//! What the helper itself does in the folder of an install. The scripts of a package run in there
//! under the rules of [`crate::reach`], and the helper under none: what it writes and reads goes
//! through no link one of them left.

use std::io::Write;
use std::path::{Path, PathBuf};

use bma_broker::Refusal;
use bma_types::Code;

use super::{Ctx, failed};
use crate::local::LockRule;
use crate::pin::Pin;

/// The marker a finished install leaves.
const INSTALLED: &str = ".installed";
/// The longest marker: a digest.
const MARKER_MAX: u64 = 256;

/// What is in the cache for a pin.
pub(crate) enum Prepared {
    /// A finished install of an admitted lock, and the digest of that lock.
    Done(String),
    /// A fresh directory for one.
    Fresh(bma_proc::WorkDir),
}

/// The finished install of `pin` when one of an admitted lock is there, else a fresh directory made
/// for it (a half-finished one, or one of another lock, is removed first).
pub(crate) fn prepare_dir(ctx: &Ctx<'_>, pin: &Pin, lock: &LockRule) -> Result<Prepared, Refusal> {
    let dir = ctx.install_dir(pin);
    if let Ok(done) = read_capped(&dir.join(INSTALLED), MARKER_MAX) {
        let done = String::from_utf8_lossy(&done).into_owned();
        let fits = match lock {
            LockRule::Any => true,
            LockRule::Must(digest) => done == *digest,
        };
        if fits {
            return Ok(Prepared::Done(done));
        }
    }
    if dir.exists() {
        std::fs::remove_dir_all(&dir).map_err(|_| Code::HelperPathRefused)?;
    }
    crate::command::private_dir(ctx.cache)?;
    let name = dir
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(Code::HelperPathRefused)?;
    let fresh = bma_proc::WorkDir::create(ctx.cache, name)?;
    Ok(Prepared::Fresh(fresh))
}

/// Writes a new file `name` in `dir`. What lies there is taken away first, a link and not what it
/// leads to.
pub(crate) fn put(dir: &Path, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    let path = dir.join(name);
    match std::fs::remove_file(&path) {
        Err(gone) if gone.kind() != std::io::ErrorKind::NotFound => return Err(gone),
        _ => {}
    }
    std::fs::File::create_new(&path)?.write_all(bytes)
}

/// `path` with its links followed, when that lies in `dir`.
pub(crate) fn inside(dir: &Path, path: &Path) -> Result<PathBuf, Refusal> {
    let real = |path: &Path| std::fs::canonicalize(path).map_err(|_| failed("bin"));
    let end = real(path)?;
    if end.starts_with(real(dir)?) {
        Ok(end)
    } else {
        Err(Refusal::from(Code::HelperPathRefused).with_cause("bin"))
    }
}

/// Leaves the marker of a finished install, naming the digest of its lock.
pub(crate) fn finish(dir: &Path, lock: &str) -> Result<(), Refusal> {
    put(dir, INSTALLED, lock.as_bytes()).map_err(|_| Code::HelperPathRefused.into())
}

/// Reads a file the runner wrote, at most `max` bytes. Nothing but a file: a pipe in its place would
/// hold this helper for ever.
pub(crate) fn read_capped(path: &Path, max: u64) -> Result<Vec<u8>, Refusal> {
    use std::io::Read;
    let unread = || Refusal::from(Code::HelperUnsupported).with_cause("runner_output");
    let regular = std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file());
    if !regular {
        return Err(unread());
    }
    let file = std::fs::File::open(path).map_err(|_| unread())?;
    let mut out = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|_| unread())?;
    if out.len() as u64 > max {
        return Err(Refusal::from(Code::HostResponseTooLarge).with_cause("runner_output"));
    }
    Ok(out)
}

/// Removes a scratch directory; a failure only leaves files under the state directory.
pub(crate) fn discard(dir: &Path) {
    if std::fs::remove_dir_all(dir).is_err() {
        tracing::warn!("a scratch directory of a stdio server could not be removed");
    }
}

#[cfg(unix)]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_goes_through_a_link_a_script_left() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let (install, theirs) = (dir.path().join("install"), dir.path().join("theirs"));
        for folder in [&install, &theirs] {
            std::fs::create_dir(folder).unwrap();
        }
        let profile = theirs.join("profile");
        std::fs::write(&profile, "theirs").unwrap();
        for name in [INSTALLED, "requirements.lock"] {
            symlink(&profile, install.join(name)).unwrap();
            assert!(read_capped(&install.join(name), 64).is_err());
            put(&install, name, b"new").unwrap();
            assert_eq!(read_capped(&install.join(name), 64).unwrap(), b"new");
        }
        // One that leads to nothing yet makes nothing there.
        symlink(theirs.join("later"), install.join("dangling")).unwrap();
        put(&install, "dangling", b"new").unwrap();
        assert!(!theirs.join("later").exists());
        assert_eq!(std::fs::read(&profile).unwrap(), b"theirs");
        symlink(&theirs, install.join("venv")).unwrap();
        assert!(inside(&install, &install.join("venv/profile")).is_err());
        assert!(inside(&install, &install.join(INSTALLED)).is_ok());
    }

    #[test]
    fn a_pipe_in_the_place_of_a_file_holds_nobody() {
        let dir = tempfile::tempdir().unwrap();
        let pipe = dir.path().join("package.json");
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        assert!(made.unwrap().success());
        assert!(read_capped(&pipe, 64).is_err());
    }
}
