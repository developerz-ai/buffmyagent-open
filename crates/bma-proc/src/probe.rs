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
    let path = std::fs::canonicalize(path).map_err(|_| Code::HelperUnsupported)?;
    let meta = std::fs::metadata(&path).map_err(|_| Code::HelperUnsupported)?;
    if !meta.is_file() || !executable(&meta) {
        return Err(Code::HelperUnsupported);
    }
    trusted(&path)?;
    Ok(Program { path })
}

/// The canonical `path` and every directory above it are owned by this user or root and
/// writable by no one else (module docs). Shared with `bma-mcphost`'s runners and pinned
/// binaries, which make their [`Program`] through [`at`] and [`find`].
///
/// # Errors
///
/// [`Code::HelperPathRefused`] for a link, a file or directory another user could change, or
/// one that cannot be read.
#[cfg(unix)]
pub fn trusted(path: &Path) -> Result<(), Code> {
    use std::os::unix::fs::MetadataExt;
    let uid = rustix::process::getuid().as_raw();
    let gid = rustix::process::getgid().as_raw();
    for step in path.ancestors() {
        let meta = std::fs::symlink_metadata(step).map_err(|_| Code::HelperPathRefused)?;
        let mode = meta.mode();
        let owner_ok = meta.uid() == uid || meta.uid() == 0;
        let others_write = mode & 0o002 != 0;
        let group_write = mode & 0o020 != 0 && meta.gid() != gid;
        if meta.file_type().is_symlink() || !owner_ok || others_write || group_write {
            return Err(Code::HelperPathRefused);
        }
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
mod tests {
    use super::*;

    #[test]
    fn a_name_with_a_path_in_it_is_refused() {
        let dirs = [PathBuf::from("/bin"), PathBuf::from("/usr/bin")];
        for name in ["", ".", "..", "../sh", "/bin/sh", "a/b", "sh\0x"] {
            assert_eq!(find(name, &dirs), Err(Code::HelperPathRefused), "{name:?}");
        }
    }

    #[test]
    fn a_relative_location_is_refused_and_a_missing_one_unsupported() {
        assert_eq!(at(Path::new("bin/sh")), Err(Code::HelperPathRefused));
        assert_eq!(
            at(Path::new("/nonexistent/example/tool")),
            Err(Code::HelperUnsupported)
        );
        assert_eq!(
            find("sh", &[PathBuf::from("relative/bin")]),
            Err(Code::HelperUnsupported)
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_or_a_plain_file_is_not_a_program() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(at(dir.path()), Err(Code::HelperUnsupported));
        let file = dir.path().join("notes.txt");
        std::fs::write(&file, "plain").unwrap();
        assert_eq!(at(&file), Err(Code::HelperUnsupported));
    }

    /// A directory under the worktree's `tmp/` (never `/tmp`, which is others-writable).
    #[cfg(unix)]
    fn private_dir() -> tempfile::TempDir {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tmp/11");
        std::fs::create_dir_all(&root).unwrap();
        tempfile::Builder::new()
            .prefix("probe-")
            .tempdir_in(std::fs::canonicalize(root).unwrap())
            .unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn a_program_another_user_could_change_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path, mode: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let dir = private_dir();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let tool = bin.join("tool");
        std::fs::write(&tool, "#!/bin/sh\n").unwrap();
        mode(&tool, 0o755);
        mode(&bin, 0o755);
        assert!(at(&tool).is_ok());
        for (file, dir, why) in [
            (0o757, 0o755, "file writable by others"),
            (0o755, 0o757, "directory writable by others"),
            (0o755, 0o1777, "sticky directory writable by others"),
        ] {
            mode(&tool, file);
            mode(&bin, dir);
            assert_eq!(at(&tool), Err(Code::HelperPathRefused), "{why}");
            assert_eq!(
                find("tool", std::slice::from_ref(&bin)),
                Err(Code::HelperPathRefused),
                "{why}"
            );
        }
        mode(&bin, 0o775);
        mode(&tool, 0o755);
        // Group-writable by the user's own primary group (umask 002) is fine; by another group of
        // theirs it is not, when there is one to test with.
        assert!(at(&tool).is_ok());
        let me = rustix::process::getgid().as_raw();
        if let Some(other) = rustix::process::getgroups()
            .unwrap_or_default()
            .into_iter()
            .map(|gid| gid.as_raw())
            .find(|gid| *gid != me)
        {
            std::os::unix::fs::chown(&bin, None, Some(other)).unwrap();
            assert_eq!(at(&tool), Err(Code::HelperPathRefused), "group {other}");
        }
        mode(&bin, 0o755);
        // Anything under the shared `/tmp` is refused as well.
        assert!(trusted(Path::new("/tmp")).is_err());
        // Root's system directories are fine.
        assert!(trusted(Path::new("/usr/bin")).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn sh_is_found_on_the_listed_dirs() {
        let program = find("sh", &[PathBuf::from("/bin"), PathBuf::from("/usr/bin")]).unwrap();
        assert!(program.path().is_absolute());
    }
}
