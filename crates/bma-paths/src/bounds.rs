//! The room a write needs, checked before anything is created (Unix): a new file needs room
//! under [`MAX_FILES`] in its skill (or agents) directory and under [`MAX_TOTAL_FILES`] in the
//! class root; each new directory needs the same room among directories, so removals cannot
//! leave an unbounded number of empty ones. Replacing a file that is there needs none.

use std::os::fd::{AsFd, BorrowedFd};

use crate::classes::{MAX_FILES, MAX_TOTAL_FILES, Rule};
use crate::tree::{Counts, count};
use crate::{Refusal, refused};

/// Refuses the write of `file` under `root/<unit_dirs>/<inner_dirs>` when it needs room that is
/// not there.
pub(crate) fn admit(
    root: BorrowedFd<'_>,
    unit_dirs: &[&str],
    inner_dirs: &[&str],
    file: &str,
) -> Result<(), Refusal> {
    let (unit, missing_unit) = walk(root, unit_dirs)?;
    let (dir, missing_inner) = match &unit {
        Some(unit) => walk(unit.as_fd(), inner_dirs)?,
        None => (None, inner_dirs.len()),
    };
    let new_dirs = missing_unit + missing_inner;
    let exists = match &dir {
        Some(dir) => crate::atomic::check_regular_or_absent(dir.as_fd(), file)?.is_some(),
        None => false,
    };
    if exists {
        return Ok(());
    }
    let in_unit = match &unit {
        Some(unit) => count(unit.as_fd(), MAX_FILES)?,
        None => Counts::default(),
    };
    let in_root = count(root, MAX_TOTAL_FILES)?;
    let full = in_unit.files >= MAX_FILES
        || in_root.files >= MAX_TOTAL_FILES
        || in_unit.dirs + missing_inner > MAX_FILES
        || in_root.dirs + new_dirs > MAX_TOTAL_FILES;
    if full {
        return Err(refused(Rule::FileCount, "path"));
    }
    Ok(())
}

/// Opens as much of `names` below `start` as is there; answers the last directory when all of
/// it is, and how many components are missing.
fn walk(
    start: BorrowedFd<'_>,
    names: &[&str],
) -> Result<(Option<std::os::fd::OwnedFd>, usize), Refusal> {
    let mut current = rustix::io::dup(start).map_err(|error| crate::nofollow::io(error, "path"))?;
    for (at, name) in names.iter().enumerate() {
        match crate::nofollow::open_dir(current.as_fd(), name, "path")? {
            Some(next) => current = next,
            None => return Ok((None, names.len() - at)),
        }
    }
    Ok((Some(current), 0))
}
