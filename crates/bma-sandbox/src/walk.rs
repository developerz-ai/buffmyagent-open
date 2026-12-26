//! From rules to grants. Landlock can only allow, and what it allows of a folder it allows of
//! everything below: a folder that holds something closed gets no grant of its own, and each of
//! its entries is visited instead. So such a folder cannot be listed, and nothing new can be made
//! directly in it: a grant for that would reach the closed one too.
//!
//! Each entry is opened from its parent's descriptor and never through a link, so a folder that
//! is swapped for a link while this runs grants nothing behind it.

use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use rustix::fs::{CWD, Dir, FileType, Mode, OFlags, fstat, openat};

use crate::Why;
use crate::rules::{Access, Rules};

/// One file or folder to grant.
pub(crate) struct Grant<'a> {
    pub(crate) fd: BorrowedFd<'a>,
    pub(crate) access: Access,
    pub(crate) folder: bool,
}

/// Called with the place and its grant.
type Give<'a> = dyn FnMut(&Path, Grant<'_>) -> Result<(), Why> + 'a;

/// Visits the disk from its root and calls `give` for every grant `rules` ask for.
///
/// # Errors
///
/// `give`'s, and [`Why::Kernel`] when the root cannot be opened.
pub(crate) fn walk(rules: &Rules, give: &mut Give<'_>) -> Result<(), Why> {
    let root = open(CWD, OsStr::new("/")).ok_or(Why::Kernel)?;
    visit(rules, &root, Path::new("/"), give)
}

fn open(parent: BorrowedFd<'_>, name: &OsStr) -> Option<OwnedFd> {
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    openat(parent, name, flags, Mode::empty()).ok()
}

/// The names in the folder `fd`; none when the person may not list it.
fn listing(fd: BorrowedFd<'_>) -> Vec<OsString> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let Ok(dir) = openat(fd, ".", flags, Mode::empty()).and_then(Dir::new) else {
        return Vec::new();
    };
    dir.filter_map(Result::ok)
        .map(|entry| OsStr::from_bytes(entry.file_name().to_bytes()).to_owned())
        .filter(|name| name != "." && name != "..")
        .collect()
}

fn visit(rules: &Rules, fd: &OwnedFd, path: &Path, give: &mut Give<'_>) -> Result<(), Why> {
    let Ok(stat) = fstat(fd) else { return Ok(()) };
    let kind = FileType::from_raw_mode(stat.st_mode);
    // What a link leads to has a place, and a rule, of its own.
    if kind == FileType::Symlink {
        return Ok(());
    }
    let folder = kind == FileType::Directory;
    let access = rules.of(path);
    if !folder || !rules.splits(path) {
        if access == Access::Closed {
            return Ok(());
        }
        let fd = fd.as_fd();
        return give(path, Grant { fd, access, folder });
    }
    let mut names = rules.names_in(path);
    if access != Access::Closed {
        names.extend(listing(fd.as_fd()));
        names.sort_unstable();
        names.dedup();
    }
    for name in names {
        // Gone, or closed to the person too.
        if let Some(child) = open(fd.as_fd(), &name) {
            visit(rules, &child, &path.join(&name), give)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    use super::*;
    use crate::Reach;

    #[test]
    fn a_folder_with_a_closed_one_is_opened_up_and_links_are_passed_over() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().canonicalize().unwrap();
        for folder in [".ssh", ".config/op", ".local/bin", "code/app"] {
            std::fs::create_dir_all(home.join(folder)).unwrap();
        }
        std::fs::write(home.join(".ssh/id"), "x").unwrap();
        symlink(".ssh", home.join("keys")).unwrap();
        let reach = Reach {
            home: home.clone(),
            ..Reach::default()
        };
        let rules = Rules::new(&reach, &[]).unwrap();
        // Another program starts for the first time between the rules and the walk.
        std::fs::create_dir_all(home.join(".made-later")).unwrap();
        let mut given: Vec<(PathBuf, Access)> = Vec::new();
        walk(&rules, &mut |path, grant| {
            given.push((path.to_owned(), grant.access));
            Ok(())
        })
        .unwrap();
        let ours: Vec<_> = given
            .iter()
            .filter_map(|(path, access)| Some((path.strip_prefix(&home).ok()?.to_str()?, *access)))
            .collect();
        assert_eq!(
            ours,
            [(".local/bin", Access::Read), ("code", Access::Write)]
        );
        // Nothing above the home either: it would reach the keys.
        assert!(given.iter().all(|(path, _)| !home.starts_with(path)));
        assert!(given.iter().any(|(path, _)| path == Path::new("/usr")));
    }
}
