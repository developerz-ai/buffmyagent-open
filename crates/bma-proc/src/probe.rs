//! [`Program`]: an executable found on this machine. The only way to name what a run executes.
//!
//! A compromised control plane must not be able to turn "start a run" into "run this file". So a
//! [`Program`] has no public constructor, no `Deserialize` and no `From<PathBuf>`: only
//! [`find`] (a bare name looked up in directories the daemon lists, the person's `PATH` and known
//! install locations) and [`at`] (one known absolute location) make one, and both check that the
//! file is an executable regular file here, then keep its canonical path.
//!
//! Another user must not be able to put a file there either: [`trusted`] refuses a file, or any
//! directory above it, owned by neither this user nor root, writable by others (a sticky `/tmp`
//! included), or writable by a group other than this user's own primary group. The exception is
//! for the private group most systems give each user (umask 002 makes `~/.local/bin` 0775);
//! where the primary group is shared, its members are trusted like the user (stated residual).

use std::ffi::OsStr;
use std::fmt;
use std::path::{Path, PathBuf};

use bma_types::Code;

/// An executable on this machine, by canonical absolute path.
///
/// Code outside this module cannot make one from a path, nor read one from a frame:
///
/// ```compile_fail
/// let program = bma_proc::Program { path: "/bin/sh".into() };
/// ```
///
/// ```compile_fail
/// let program: bma_proc::Program = serde_json::from_str("\"/bin/sh\"").unwrap();
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Program {
    path: PathBuf,
}

impl Program {
    /// Its canonical path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl fmt::Debug for Program {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Program({})", self.path.display())
    }
}

/// Finds `name` in `dirs`, the first directory that holds an executable file of that name.
///
/// `name` is a bare file name (`claude`, `sh`): a separator, `..`, `.` or an empty name is
/// [`Code::HelperPathRefused`]. Relative directories are skipped. Nothing found is
/// [`Code::HelperUnsupported`]: the runtime is not installed here.
pub fn find(name: &str, dirs: &[PathBuf]) -> Result<Program, Code> {
    let bare = !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\', '\0'])
        && Path::new(name).file_name() == Some(OsStr::new(name));
    if !bare {
        return Err(Code::HelperPathRefused);
    }
    // The first executable found is the one the person's search order runs: when another user
    // could have put it there it is refused, never passed over for a later one.
    for dir in dirs.iter().filter(|dir| dir.is_absolute()) {
        match at(&dir.join(name)) {
            Err(Code::HelperUnsupported) => {}
            found => return found,
        }
    }
    Err(Code::HelperUnsupported)
}

/// The program at the absolute `path`, a location the adapter knows (`/usr/local/bin/x`).
///
/// A relative path is [`Code::HelperPathRefused`]; a path that is not an executable regular file
/// after following links is [`Code::HelperUnsupported`].
pub fn at(path: &Path) -> Result<Program, Code> {
    if !path.is_absolute() {
        return Err(Code::HelperPathRefused);
    }
    let named = path;
    let path = std::fs::canonicalize(path).map_err(|_| Code::HelperUnsupported)?;
    let meta = std::fs::metadata(&path).map_err(|_| Code::HelperUnsupported)?;
    if !meta.is_file() || !executable(&meta) {
        return Err(Code::HelperUnsupported);
    }
    trusted(named)?;
    Ok(Program { path })
}

/// `path`, as named, and everything it resolves through are owned by this user or root and
/// writable by no one else (module docs). The walk is done here, one component at a time: the
/// directory the name sits in (a `PATH` entry), every link on the way (owned by this user or
/// root; a link's own mode means nothing) and every directory a link leads to are checked, not
/// only the final file. Shared with `bma-mcphost`'s runners and pinned binaries, which make
/// their [`Program`] through [`at`] and [`find`].
///
/// # Errors
///
/// [`Code::HelperPathRefused`] for an entry another user could change, more than 40 links, or
/// one that cannot be read.
#[cfg(unix)]
pub fn trusted(path: &Path) -> Result<(), Code> {
    use std::ffi::OsString;
    use std::path::Component;
    let refused = |_| Code::HelperPathRefused;
    let mut pending: Vec<OsString> = Vec::new();
    let push = |pending: &mut Vec<OsString>, path: &Path| {
        let names: Vec<OsString> = path
            .components()
            .filter_map(|part| match part {
                Component::Normal(name) => Some(name.to_owned()),
                Component::ParentDir => Some("..".into()),
                _ => None,
            })
            .collect();
        pending.extend(names.into_iter().rev());
    };
    push(&mut pending, path);
    let mut current = PathBuf::from("/");
    check_entry(&std::fs::symlink_metadata(&current).map_err(refused)?)?;
    let mut links = 0;
    while let Some(name) = pending.pop() {
        if name == ".." {
            current.pop();
            continue;
        }
        let next = current.join(&name);
        let meta = std::fs::symlink_metadata(&next).map_err(refused)?;
        check_entry(&meta)?;
        if meta.file_type().is_symlink() {
            links += 1;
            if links > 40 {
                return Err(Code::HelperPathRefused);
            }
            let target = std::fs::read_link(&next).map_err(refused)?;
            if target.is_absolute() {
                current = PathBuf::from("/");
            }
            push(&mut pending, &target);
        } else {
            current = next;
        }
    }
    Ok(())
}

/// One entry: owned by this user or root; unless it is a link, writable by no one else (a group
/// other than this user's primary group included).
#[cfg(unix)]
fn check_entry(meta: &std::fs::Metadata) -> Result<(), Code> {
    use std::os::unix::fs::MetadataExt;
    let uid = rustix::process::getuid().as_raw();
    let gid = rustix::process::getgid().as_raw();
    let owner_ok = meta.uid() == uid || meta.uid() == 0;
    let link = meta.file_type().is_symlink();
    let others_write = meta.mode() & 0o002 != 0;
    let group_write = meta.mode() & 0o020 != 0 && meta.gid() != gid;
    if !owner_ok || (!link && (others_write || group_write)) {
        return Err(Code::HelperPathRefused);
    }
    Ok(())
}

/// Not a Unix system: ownership is not read here (owner-blocked, like the rest of runs).
#[cfg(not(unix))]
pub fn trusted(_path: &Path) -> Result<(), Code> {
    Ok(())
}

#[cfg(unix)]
fn executable(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn executable(_meta: &std::fs::Metadata) -> bool {
    true
}

#[cfg(test)]
#[path = "probe_tests.rs"]
mod tests;
