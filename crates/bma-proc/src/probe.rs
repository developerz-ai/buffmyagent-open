//! [`Program`]: an executable found on this machine. The only way to name what a run executes.
//!
//! A compromised control plane must not be able to turn "start a run" into "run this file". So a
//! [`Program`] has no public constructor, no `Deserialize` and no `From<PathBuf>`: only
//! [`find`] (a bare name looked up in directories the daemon lists, the person's `PATH` and known
//! install locations) and [`at`] (one known absolute location) make one, and both check that the
//! file is an executable regular file here, then keep its canonical path.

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
    dirs.iter()
        .filter(|dir| dir.is_absolute())
        .find_map(|dir| at(&dir.join(name)).ok())
        .ok_or(Code::HelperUnsupported)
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
    Ok(Program { path })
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

    #[cfg(unix)]
    #[test]
    fn sh_is_found_on_the_listed_dirs() {
        let program = find("sh", &[PathBuf::from("/bin"), PathBuf::from("/usr/bin")]).unwrap();
        assert!(program.path().is_absolute());
    }
}
