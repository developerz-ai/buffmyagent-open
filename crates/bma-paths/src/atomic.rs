//! Atomic replace of one file in a directory held by descriptor (Unix).
//!
//! 1. What is at the name now must be nothing or a regular file: a symlink, FIFO, device,
//!    socket or directory is refused, not written through.
//! 2. A temp file `.bma-tmp-<16 random hex>` is created in the same directory with
//!    `O_CREAT | O_EXCL | O_NOFOLLOW` and mode `0644`: a name planted ahead (a symlink, a file)
//!    makes the create fail, and a fresh name is drawn.
//! 3. The bytes are written and synced, the temp file is renamed over the name, and the
//!    directory is synced. `renameat` replaces a directory entry and never follows one, so a
//!    regular file hard linked from elsewhere keeps its old bytes there.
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

/// Mode of a file this crate writes: never executable. The umask only tightens it.
const FILE_MODE: u32 = 0o644;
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
    let (temp, fd) = create_temp(dir)?;
    let result = fill(File::from(fd), bytes)
        .and_then(|()| rustix::fs::renameat(dir, temp.as_str(), dir, name))
        .map_err(|error| io(error, "path"));
    if result.is_err() {
        // Best effort: the temp name is ours and holds no secret.
        let _ = rustix::fs::unlinkat(dir, temp.as_str(), AtFlags::empty());
    }
    result?;
    rustix::fs::fsync(dir).map_err(|error| io(error, "path"))
}

/// Writes and syncs the temp file.
fn fill(mut file: File, bytes: &[u8]) -> Result<(), Errno> {
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|error| Errno::from_io_error(&error).unwrap_or(Errno::IO))
}

/// Creates a fresh temp file in `dir`, never through a link.
fn create_temp(dir: BorrowedFd<'_>) -> Result<(String, OwnedFd), Refusal> {
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    for _ in 0..TEMP_ATTEMPTS {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).map_err(|_| io(Errno::IO, "path"))?;
        let name: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let name = format!("{TEMP_PREFIX}{name}");
        match rustix::fs::openat(dir, name.as_str(), flags, Mode::from_raw_mode(FILE_MODE)) {
            Ok(fd) => return Ok((name, fd)),
            Err(Errno::EXIST | Errno::LOOP) => {}
            Err(error) => return Err(io(error, "path")),
        }
    }
    Err(io(Errno::EXIST, "path"))
}
