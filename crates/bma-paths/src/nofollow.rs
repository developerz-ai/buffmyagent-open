//! Opening directories one component at a time, from the parent's descriptor, never following a
//! link (Unix).
//!
//! Each step is `openat(parent, name, O_DIRECTORY | O_NOFOLLOW)`. A symlink in the place of a
//! directory makes that call fail, and the failure is classified with `fstatat(…,
//! AT_SYMLINK_NOFOLLOW)` to name the rule. Nothing here takes a path with a separator in it, so
//! the kernel never resolves more than the one name it is handed.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

use crate::classes::Rule;
use crate::{Refusal, refused};

/// Mode of a directory this crate creates: owner only. The umask only tightens it.
const DIR_MODE: u32 = 0o700;

fn dir_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

/// An `io` refusal. The cause is the error's text, never the path.
pub(crate) fn io(error: Errno, at: &'static str) -> Refusal {
    refused(Rule::Io, at).with_cause(error.to_string())
}

/// Opens the base directory the machine named. Its last component must not be a symlink; the
/// components above it are the machine's own.
pub(crate) fn open_base(base: &Path) -> Result<OwnedFd, Refusal> {
    match rustix::fs::open(base, dir_flags(), Mode::empty()) {
        Ok(fd) => Ok(fd),
        Err(error) => {
            let kind = rustix::fs::lstat(base)
                .ok()
                .map(|s| FileType::from_raw_mode(s.st_mode));
            Err(classify(error, kind, "base"))
        }
    }
}

/// The file type of `name` in `dir`, without following a link; `None` when nothing is there.
pub(crate) fn kind_of(
    dir: BorrowedFd<'_>,
    name: &str,
    at: &'static str,
) -> Result<Option<FileType>, Refusal> {
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(FileType::from_raw_mode(stat.st_mode))),
        Err(Errno::NOENT) => Ok(None),
        Err(error) => Err(io(error, at)),
    }
}

/// Opens the directory `name` in `dir`; `None` when it does not exist.
pub(crate) fn open_dir(
    dir: BorrowedFd<'_>,
    name: &str,
    at: &'static str,
) -> Result<Option<OwnedFd>, Refusal> {
    match rustix::fs::openat(dir, name, dir_flags(), Mode::empty()) {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::NOENT) => Ok(None),
        Err(error) => {
            let kind = kind_of(dir, name, at)?;
            Err(classify(error, kind, at))
        }
    }
}

/// Opens the directory `name` in `dir`, creating it (mode `0700`) when it does not exist.
pub(crate) fn ensure_dir(
    dir: BorrowedFd<'_>,
    name: &str,
    at: &'static str,
) -> Result<OwnedFd, Refusal> {
    if let Some(fd) = open_dir(dir, name, at)? {
        return Ok(fd);
    }
    // `mkdirat` does not follow a link either: a symlink planted since the open answers EEXIST,
    // and the second open refuses it.
    match rustix::fs::mkdirat(dir, name, Mode::from_raw_mode(DIR_MODE)) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(error) => return Err(io(error, at)),
    }
    open_dir(dir, name, at)?.ok_or_else(|| io(Errno::NOENT, at))
}

/// Walks `names` from `start`, creating what is missing.
pub(crate) fn ensure_chain(
    start: BorrowedFd<'_>,
    names: &[&str],
    at: &'static str,
) -> Result<OwnedFd, Refusal> {
    let mut current = rustix::io::dup(start).map_err(|error| io(error, at))?;
    for name in names {
        current = ensure_dir(current.as_fd(), name, at)?;
    }
    Ok(current)
}

/// Walks `names` from `start` without creating anything; `None` when a directory is missing.
pub(crate) fn open_chain(
    start: BorrowedFd<'_>,
    names: &[&str],
    at: &'static str,
) -> Result<Option<OwnedFd>, Refusal> {
    let mut current = rustix::io::dup(start).map_err(|error| io(error, at))?;
    for name in names {
        match open_dir(current.as_fd(), name, at)? {
            Some(next) => current = next,
            None => return Ok(None),
        }
    }
    Ok(Some(current))
}

/// Names the rule of a failed directory open from what is at the name.
fn classify(error: Errno, kind: Option<FileType>, at: &'static str) -> Refusal {
    match kind {
        Some(FileType::Symlink) => refused(Rule::Symlink, at),
        Some(FileType::Directory) | None => io(error, at),
        Some(_) => refused(Rule::NotDirectory, at),
    }
}
