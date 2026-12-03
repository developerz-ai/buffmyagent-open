//! The helper's directories on this machine.
//!
//! | Path | Holds | Mode |
//! |---|---|---|
//! | `<config>/` | `keys.bin` when there is no OS keystore | 0700 |
//! | `<config>/enrolments/<org-slug>/` | `enrolment.json`, `pins.json`, `gates.json`, `writers.json`, `consumed.redb`, `local.json`, `workspaces.json` | 0700, files 0600 |
//! | `<state>/` | `daemon.lock` (one daemon per state directory) | 0700 |
//! | `<state>/<org-slug>/` | the enrolment's handles, logs, `paused` | 0700 |
//!
//! None of these files holds a secret. A directory open to others (group or world writable on
//! unix, or another owner) is refused before anything in it is read: someone else could swap a
//! trust file or a socket there.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use bma_capability::Dirs;
use bma_pairing::is_org_slug;
use bma_types::Code;

/// The directory of every enrolment, under the config directory.
pub const ENROLMENTS: &str = "enrolments";
/// The lock file under the state directory.
pub const LOCK_FILE: &str = "daemon.lock";

/// The two roots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    /// What a person set up: one directory per enrolment.
    pub config_dir: PathBuf,
    /// The helper's own state.
    pub state_dir: PathBuf,
}

/// Why a directory was refused.
#[derive(Debug, thiserror::Error)]
pub enum DirError {
    /// The state root is the config root, sits in its enrolments, or holds them: an org's
    /// directories of one root could then be another's of the other.
    #[error(
        "the state directory {0} overlaps the config directory's enrolments: set BMA_STATE_DIR elsewhere"
    )]
    Overlap(PathBuf),
    /// Group or world writable, or another user's.
    #[error("{0} is open to other users: run `chmod 700` on it")]
    Open(PathBuf),
    /// Not a directory (a file or a link in its place).
    #[error("{0} is not a directory")]
    NotADirectory(PathBuf),
    /// The disk refused.
    #[error("{0} could not be created or read: {1}")]
    Io(PathBuf, io::Error),
}

impl From<DirError> for Code {
    fn from(_: DirError) -> Self {
        Code::HelperEnrolmentInvalid
    }
}

impl Layout {
    /// The layout under these roots.
    #[must_use]
    pub fn new(config_dir: impl Into<PathBuf>, state_dir: impl Into<PathBuf>) -> Self {
        Self {
            config_dir: config_dir.into(),
            state_dir: state_dir.into(),
        }
    }

    /// The directories of `slug`. `None` for a slug that could leave the directory.
    #[must_use]
    pub fn dirs(&self, slug: &str) -> Option<Dirs> {
        is_org_slug(slug).then(|| Dirs {
            enrolment: self.config_dir.join(ENROLMENTS).join(slug),
            state: self.state_dir.join(slug),
        })
    }

    /// Refuses roots that overlap: the state root equal to the config root, inside
    /// `<config>/enrolments`, or holding it; and any root with a `..` component. The parts that
    /// exist are resolved (links followed) before comparing, and the comparison is made as
    /// written and lowercased, since a case-insensitive disk (macOS, Windows) makes `State` and
    /// `state` one folder.
    ///
    /// # Errors
    ///
    /// [`DirError::Overlap`].
    pub fn check(&self) -> Result<(), DirError> {
        let overlap = || DirError::Overlap(self.state_dir.clone());
        let lower = |path: &Path| PathBuf::from(path.to_string_lossy().to_lowercase());
        let config = resolved(&self.config_dir).ok_or_else(overlap)?;
        let state = resolved(&self.state_dir).ok_or_else(overlap)?;
        let enrolments = config.join(ENROLMENTS);
        for (config, state, enrolments) in [
            (config.clone(), state.clone(), enrolments.clone()),
            (lower(&config), lower(&state), lower(&enrolments)),
        ] {
            if state == config || state.starts_with(&enrolments) || enrolments.starts_with(&state) {
                return Err(overlap());
            }
        }
        Ok(())
    }

    /// Creates (0700) or checks every directory of `slug`.
    ///
    /// # Errors
    ///
    /// A directory open to others, not a directory, or the disk refused.
    pub fn prepare(&self, slug: &str) -> Result<Dirs, DirError> {
        self.check()?;
        let dirs = self
            .dirs(slug)
            .ok_or_else(|| DirError::NotADirectory(PathBuf::from(slug)))?;
        private_dir(&self.config_dir)?;
        private_dir(&self.config_dir.join(ENROLMENTS))?;
        private_dir(&dirs.enrolment)?;
        private_dir(&self.state_dir)?;
        private_dir(&dirs.state)?;
        Ok(dirs)
    }

    /// The slugs enrolled on this machine, sorted. A name that is not a slug is skipped.
    ///
    /// # Errors
    ///
    /// The enrolments directory is open to others or unreadable.
    pub fn enrolled(&self) -> Result<Vec<String>, DirError> {
        self.check()?;
        let root = self.config_dir.join(ENROLMENTS);
        match fs::symlink_metadata(&root) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(DirError::Io(root, error)),
            Ok(_) => check_private(&root)?,
        }
        let entries = fs::read_dir(&root).map_err(|error| DirError::Io(root.clone(), error))?;
        let mut slugs: Vec<String> = entries
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| is_org_slug(name))
            .collect();
        slugs.sort();
        Ok(slugs)
    }

    /// Takes the state directory's lock, so two daemons never run on one state directory. Held
    /// until the returned file is dropped (the process exits).
    ///
    /// # Errors
    ///
    /// `X_HELPER_BUSY` when another daemon holds it; `X_HELPER_ENROLMENT_INVALID` when the
    /// directory is refused.
    pub fn lock(&self) -> Result<File, Code> {
        self.check()?;
        private_dir(&self.state_dir)?;
        let mut options = fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options
            .open(self.state_dir.join(LOCK_FILE))
            .map_err(|_| Code::HelperEnrolmentInvalid)?;
        file.try_lock().map_err(|_| Code::HelperBusy)?;
        Ok(file)
    }
}

/// `path` with its longest existing ancestor resolved and the rest appended; `None` for a path
/// with a `..` component.
fn resolved(path: &Path) -> Option<PathBuf> {
    use std::path::Component;
    if path.components().any(|part| part == Component::ParentDir) {
        return None;
    }
    let mut existing = path.to_path_buf();
    let mut rest = Vec::new();
    loop {
        if let Ok(real) = existing.canonicalize() {
            return Some(
                rest.iter()
                    .rev()
                    .fold(real, |acc: PathBuf, part| acc.join(part)),
            );
        }
        rest.push(existing.file_name()?.to_os_string());
        if !existing.pop() {
            return Some(path.to_path_buf());
        }
        if existing.as_os_str().is_empty() {
            existing = PathBuf::from(".");
        }
    }
}

/// Creates `dir` mode 0700 when missing, then checks it.
///
/// # Errors
///
/// As [`check_private`], or the disk refused.
pub fn private_dir(dir: &Path) -> Result<(), DirError> {
    match fs::symlink_metadata(dir) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            builder
                .create(dir)
                .map_err(|error| DirError::Io(dir.to_path_buf(), error))?;
        }
        Err(error) => return Err(DirError::Io(dir.to_path_buf(), error)),
    }
    check_private(dir)
}

/// Refuses a directory that is a link, another user's, or writable by group or others.
///
/// # Errors
///
/// [`DirError::Open`] or [`DirError::NotADirectory`].
pub fn check_private(dir: &Path) -> Result<(), DirError> {
    let meta = fs::symlink_metadata(dir).map_err(|error| DirError::Io(dir.to_path_buf(), error))?;
    if !meta.is_dir() {
        return Err(DirError::NotADirectory(dir.to_path_buf()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mine = meta.uid() == rustix::process::getuid().as_raw();
        if !mine || meta.mode() & 0o022 != 0 {
            return Err(DirError::Open(dir.to_path_buf()));
        }
    }
    Ok(())
}

/// The pause of an enrolment, kept in `<state>/<slug>/paused` so a restart stays paused: the id
/// on one line, no secret.
pub mod pause {
    use super::*;

    const FILE: &str = "paused";

    /// The stored pause id, if any.
    #[must_use]
    pub fn read(state: &Path) -> Option<String> {
        let text = fs::read_to_string(state.join(FILE)).ok()?;
        let id = text.trim();
        let ok = (1..=64).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        ok.then(|| id.to_owned())
    }

    /// Stores or clears the pause.
    ///
    /// # Errors
    ///
    /// The disk refused.
    pub fn write(state: &Path, pause: Option<&str>) -> io::Result<()> {
        match pause {
            Some(id) => crate::keyfile::write_private(&state.join(FILE), id.as_bytes()),
            None => match fs::remove_file(state.join(FILE)) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
                _ => Ok(()),
            },
        }
    }
}
