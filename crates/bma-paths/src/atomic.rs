//! Atomic replace of one file in a directory held by descriptor (Unix).
//!
//! 1. What is at the name now must be nothing or a regular file: a symlink, FIFO, device,
//!    socket or directory is refused, not written through.
//! 2. A temp file `.bma-tmp-<16 random hex>` is created in the same directory with
//!    `O_CREAT | O_EXCL | O_NOFOLLOW` and mode `0600` (only the person's account reads it; the
//!    client runs as that user): a name planted ahead (a symlink, a file) makes the create fail,
//!    and a fresh name is drawn.
//! 3. The bytes are written and synced, the temp file is renamed over the name, and the
//!    directory is synced. `renameat` replaces a directory entry and never follows one, so a
//!    regular file hard linked from elsewhere keeps its old bytes there. Once the rename is done
//!    the file is written: a failed directory sync is logged, not answered as a refusal.
//!
//! On any failure the temp file is removed.

use std::fs::File;
use std::io::Write;
use std::os::fd::{BorrowedFd, OwnedFd};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

use crate::classes::Rule;
use crate::nofollow::{io, kind_of};
use crate::{Refusal, refused};

/// Mode of a file this crate writes: owner only, never executable. The umask only tightens it.
const FILE_MODE: Mode = Mode::RUSR.union(Mode::WUSR);
/// The prefix of a temp file; the path rules refuse every name with a leading dot.
pub(crate) const TEMP_PREFIX: &str = ".bma-tmp-";
/// Fresh names drawn before giving up on a directory full of planted ones.
const TEMP_ATTEMPTS: usize = 8;

/// Refuses anything at `name` that is there and is not a regular file.
pub(crate) fn check_regular_or_absent(
    dir: BorrowedFd<'_>,
    name: &str,
) -> Result<Option<FileType>, Refusal> {
    match kind_of(dir, name, "path")? {
        None => Ok(None),
        Some(FileType::RegularFile) => Ok(Some(FileType::RegularFile)),
        Some(FileType::Symlink) => Err(refused(Rule::Symlink, "path")),
        Some(_) => Err(refused(Rule::NotRegularFile, "path")),
    }
}

/// Replaces `name` in `dir` with `bytes`, atomically.
pub(crate) fn write_file(dir: BorrowedFd<'_>, name: &str, bytes: &[u8]) -> Result<(), Refusal> {
    check_regular_or_absent(dir, name)?;
    let (temp, fd) = create_temp(dir, random_name)?;
    let result = fill(File::from(fd), bytes)
        .and_then(|()| rustix::fs::renameat(dir, temp.as_str(), dir, name))
        .map_err(|error| io(error, "path"));
    if result.is_err() {
        // Best effort: the temp name is ours and holds no secret.
        let _ = rustix::fs::unlinkat(dir, temp.as_str(), AtFlags::empty());
    }
    result?;
    if let Err(error) = rustix::fs::fsync(dir) {
        tracing::warn!(
            errno = error.raw_os_error(),
            "paths: the directory sync failed after a write"
        );
    }
    Ok(())
}

/// Writes and syncs the temp file.
fn fill(mut file: File, bytes: &[u8]) -> Result<(), Errno> {
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|error| Errno::from_io_error(&error).unwrap_or(Errno::IO))
}

/// A temp name no one can guess ahead: [`TEMP_PREFIX`] and 16 random hex digits.
fn random_name() -> Result<String, Refusal> {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).map_err(|_| io(Errno::IO, "path"))?;
    let name: String = random.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("{TEMP_PREFIX}{name}"))
}

/// Creates a fresh temp file in `dir` under a name `next` draws, never through a link: a name
/// already taken (a planted link or file) draws another, [`TEMP_ATTEMPTS`] at most.
fn create_temp(
    dir: BorrowedFd<'_>,
    mut next: impl FnMut() -> Result<String, Refusal>,
) -> Result<(String, OwnedFd), Refusal> {
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    for _ in 0..TEMP_ATTEMPTS {
        let name = next()?;
        match rustix::fs::openat(dir, name.as_str(), flags, FILE_MODE) {
            Ok(fd) => return Ok((name, fd)),
            Err(Errno::EXIST | Errno::LOOP) => {}
            Err(error) => return Err(io(error, "path")),
        }
    }
    Err(io(Errno::EXIST, "path"))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// The names `create_temp` draws, in order, from `names`.
    fn drawn(names: &[&str]) -> impl FnMut() -> Result<String, Refusal> {
        let mut names: Vec<String> = names.iter().rev().map(|n| (*n).to_owned()).collect();
        move || Ok(names.pop().unwrap_or_else(|| "spare".to_owned()))
    }

    #[test]
    fn a_planted_name_draws_another_and_eight_taken_give_up() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::write(&outside, b"keep").unwrap();
        std::os::unix::fs::symlink(&outside, dir.path().join(".bma-tmp-link")).unwrap();
        std::fs::write(dir.path().join(".bma-tmp-file"), b"planted").unwrap();
        let fd = rustix::fs::open(
            dir.path(),
            OFlags::DIRECTORY | OFlags::RDONLY,
            Mode::empty(),
        )
        .unwrap();
        use std::os::fd::AsFd;
        let (name, _) = create_temp(
            fd.as_fd(),
            drawn(&[".bma-tmp-link", ".bma-tmp-file", ".bma-tmp-ok"]),
        )
        .unwrap();
        assert_eq!(name, ".bma-tmp-ok");
        assert_eq!(std::fs::read(&outside).unwrap(), b"keep");
        assert_eq!(
            std::fs::read(dir.path().join(".bma-tmp-file")).unwrap(),
            b"planted"
        );
        let taken = [".bma-tmp-link"; TEMP_ATTEMPTS];
        assert!(create_temp(fd.as_fd(), drawn(&taken)).is_err());
    }
}
