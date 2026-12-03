//! Walking a contained directory by descriptor: count, list, remove (Unix).
//!
//! A walk reads the names of a directory, then looks at each with `fstatat(…,
//! AT_SYMLINK_NOFOLLOW)` and enters a subdirectory only through
//! [`open_dir`](crate::nofollow::open_dir). A symlink is an entry like a file: it is counted and
//! may be unlinked, and its target is never read, listed or removed. Every walk stops at
//! [`MAX_DEPTH`] and at [`MAX_WALK`] entries.

use std::os::fd::{AsFd, BorrowedFd};

use rustix::fs::{AtFlags, Dir, FileType};

use crate::classes::{MAX_DEPTH, Rule};
use crate::nofollow::{io, kind_of, open_dir};
use crate::{Refusal, refused};

/// Entries one walk visits before it is refused.
pub(crate) const MAX_WALK: usize = 20_000;

/// The names in `dir`, without `.` and `..`. A name that is not UTF-8 is skipped: no path this
/// crate accepts can name it.
fn names(dir: BorrowedFd<'_>) -> Result<Vec<String>, Refusal> {
    let mut found = Vec::new();
    for entry in Dir::read_from(dir).map_err(|error| io(error, "path"))? {
        let entry = entry.map_err(|error| io(error, "path"))?;
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        if name != "." && name != ".." {
            found.push(name.to_owned());
        }
        if found.len() > MAX_WALK {
            return Err(refused(Rule::FileCount, "path"));
        }
    }
    Ok(found)
}

/// What is under a directory: entries that are not directories, and directories.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Counts {
    pub(crate) files: usize,
    pub(crate) dirs: usize,
}

/// Counts what is under `dir`, stopping once either count passes `cap`. A temp file a crashed
/// write left (`.bma-tmp-*`, a regular file) is removed, not counted: the caller holds the
/// process's write turn, so no write of its own is in flight.
pub(crate) fn count(dir: BorrowedFd<'_>, cap: usize) -> Result<Counts, Refusal> {
    let mut counts = Counts::default();
    count_into(dir, cap, 0, &mut counts)?;
    Ok(counts)
}

fn count_into(
    dir: BorrowedFd<'_>,
    cap: usize,
    depth: usize,
    counts: &mut Counts,
) -> Result<(), Refusal> {
    for name in names(dir)? {
        if counts.files > cap || counts.dirs > cap {
            return Ok(());
        }
        match kind_of(dir, &name, "path")? {
            Some(FileType::Directory) => {
                counts.dirs += 1;
                if depth < MAX_DEPTH
                    && let Some(child) = open_dir(dir, &name, "path")?
                {
                    count_into(child.as_fd(), cap, depth + 1, counts)?;
                }
            }
            Some(FileType::RegularFile) if name.starts_with(crate::atomic::TEMP_PREFIX) => {
                unlink(dir, &name, AtFlags::empty())?;
            }
            None => {}
            Some(_) => counts.files += 1,
        }
    }
    Ok(())
}

/// The relative paths of the regular files under `dir`, `/`-separated, prefixed by `prefix`.
pub(crate) fn regular_files(dir: BorrowedFd<'_>, prefix: &str) -> Result<Vec<String>, Refusal> {
    let mut found = Vec::new();
    let mut visited = 0;
    files_into(dir, prefix, 0, &mut visited, &mut found)?;
    found.sort();
    Ok(found)
}

fn files_into(
    dir: BorrowedFd<'_>,
    prefix: &str,
    depth: usize,
    visited: &mut usize,
    found: &mut Vec<String>,
) -> Result<(), Refusal> {
    for name in names(dir)? {
        *visited += 1;
        if *visited > MAX_WALK {
            return Err(refused(Rule::FileCount, "path"));
        }
        let path = format!("{prefix}{name}");
        match kind_of(dir, &name, "path")? {
            Some(FileType::RegularFile) => found.push(path),
            Some(FileType::Directory) if depth + 1 < MAX_DEPTH => {
                if let Some(child) = open_dir(dir, &name, "path")? {
                    files_into(
                        child.as_fd(),
                        &format!("{path}/"),
                        depth + 1,
                        visited,
                        found,
                    )?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Removes `name` from `dir`: a file or a symlink is unlinked, a directory is emptied first.
/// Answers whether anything was there.
pub(crate) fn remove_entry(dir: BorrowedFd<'_>, name: &str) -> Result<bool, Refusal> {
    let mut visited = 0;
    remove_at(dir, name, 0, &mut visited)
}

fn remove_at(
    dir: BorrowedFd<'_>,
    name: &str,
    depth: usize,
    visited: &mut usize,
) -> Result<bool, Refusal> {
    *visited += 1;
    if *visited > MAX_WALK {
        return Err(refused(Rule::FileCount, "path"));
    }
    match kind_of(dir, name, "path")? {
        None => Ok(false),
        Some(FileType::Directory) => {
            if depth >= MAX_DEPTH {
                return Err(refused(Rule::TooDeep, "path"));
            }
            // Opened without following: a symlink swapped in since the stat is refused here.
            if let Some(child) = open_dir(dir, name, "path")? {
                for inner in names(child.as_fd())? {
                    remove_at(child.as_fd(), &inner, depth + 1, visited)?;
                }
            }
            unlink(dir, name, AtFlags::REMOVEDIR)
        }
        Some(_) => unlink(dir, name, AtFlags::empty()),
    }
}

fn unlink(dir: BorrowedFd<'_>, name: &str, flags: AtFlags) -> Result<bool, Refusal> {
    match rustix::fs::unlinkat(dir, name, flags) {
        Ok(()) => Ok(true),
        Err(rustix::io::Errno::NOENT) => Ok(false),
        Err(error) => Err(io(error, "path")),
    }
}
