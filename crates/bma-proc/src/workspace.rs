//! Workspaces (slice step 4): a person binds a directory of this machine to a project, here, at
//! the machine. A run's working directory is a [`WorkDir`], and only a lookup of a binding (or a
//! directory the daemon made) produces one: no frame can name a path.
//!
//! `workspaces.json` in the enrolment's config directory holds one row per project: the project,
//! the absolute canonical path, a label (the only thing the cloud sees) and whether it is a git
//! checkout. Every path is canonicalized first (links resolved), then compared:
//!
//! | Refused | Why |
//! |---|---|
//! | a relative path | there is no "here" for a daemon |
//! | `/`, the home directory itself | a run would own the machine or the person's whole home |
//! | anything under the helper's config or state directory, or above it | a run would reach enrolments, pins, handles |
//!
//! A lookup reads the file again and checks the row again, so a row edited on disk by another
//! process is held to the same rules; the spawn checks the directory once more, and the run's
//! trampoline compares `getcwd()` after `chdir` (a swap between lookup and spawn is refused).

use std::path::{Path, PathBuf};

use bma_types::{Code, ProjectRef};
use serde::{Deserialize, Serialize};

/// The file name, in the enrolment's config directory.
pub const FILE: &str = "workspaces.json";
const LABEL_MAX: usize = 64;

/// A working directory a run may start in. Built only by [`Workspaces::lookup`] or
/// [`WorkDir::create`]:
///
/// ```compile_fail
/// let cwd = bma_proc::WorkDir { path: "/".into() };
/// ```
///
/// ```compile_fail
/// let cwd: bma_proc::WorkDir = serde_json::from_str("\"/\"").unwrap();
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkDir {
    path: PathBuf,
}

impl WorkDir {
    /// Its canonical path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Makes a new, empty directory `name` (a slug: `a-z`, `0-9`, `-`, `_`) under the daemon's
    /// own `parent` (a run's scratch space). An existing directory is [`Code::HelperBusy`].
    pub fn create(parent: &Path, name: &str) -> Result<Self, Code> {
        let slug = !name.is_empty()
            && name.len() <= LABEL_MAX
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
        if !slug || !parent.is_absolute() {
            return Err(Code::HelperPathRefused);
        }
        let parent = std::fs::canonicalize(parent).map_err(|_| Code::HelperPathRefused)?;
        let path = parent.join(name);
        std::fs::create_dir(&path).map_err(|error| match error.kind() {
            std::io::ErrorKind::AlreadyExists => Code::HelperBusy,
            _ => Code::HelperPathRefused,
        })?;
        Ok(Self { path })
    }

    /// Checks again, just before a spawn, that the path still resolves to itself.
    pub(crate) fn recheck(&self) -> Result<(), Code> {
        match std::fs::canonicalize(&self.path) {
            Ok(now) if now == self.path && now.is_dir() => Ok(()),
            _ => {
                tracing::warn!("a working directory changed between lookup and spawn");
                Err(Code::HelperPathRefused)
            }
        }
    }
}

/// One binding, as stored and as `list` shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binding {
    /// The project, `<org>/<project>`.
    pub project: ProjectRef,
    /// The absolute canonical path.
    pub path: PathBuf,
    /// What the cloud is told.
    pub label: String,
    /// A git checkout (`.git` at its top).
    pub git: bool,
}

#[derive(Default, Serialize, Deserialize)]
struct File {
    version: u32,
    workspaces: Vec<Binding>,
}

/// The directories no binding may be, contain, or sit under.
#[derive(Clone, Debug)]
pub struct Forbidden {
    home: Option<PathBuf>,
    inside: Vec<PathBuf>,
}

impl Forbidden {
    /// The person's home (`None` when the caller does not know it: the config and state
    /// directories are under it on every supported system, so it is still refused as their
    /// ancestor), and the helper's config and state directories.
    #[must_use]
    pub fn new(home: Option<&Path>, config_dir: &Path, state_dir: &Path) -> Self {
        Self {
            home: home.map(resolved),
            inside: vec![resolved(config_dir), resolved(state_dir)],
        }
    }

    fn check(&self, path: &Path) -> Result<(), Code> {
        let refused = path.parent().is_none()
            || self.home.as_deref() == Some(path)
            || self
                .inside
                .iter()
                .any(|dir| path.starts_with(dir) || dir.starts_with(path));
        if refused {
            return Err(Code::HelperPathRefused);
        }
        Ok(())
    }
}

/// `path` canonicalized as far as it exists, the rest appended: a state directory that is not
/// made yet still compares by its real parent.
fn resolved(path: &Path) -> PathBuf {
    let mut missing = Vec::new();
    let mut at = path.to_path_buf();
    loop {
        if let Ok(real) = std::fs::canonicalize(&at) {
            return missing.iter().rev().fold(real, |acc, part| acc.join(part));
        }
        match (at.file_name().map(ToOwned::to_owned), at.parent()) {
            (Some(name), Some(parent)) => {
                missing.push(name);
                at = parent.to_path_buf();
            }
            _ => return path.to_path_buf(),
        }
    }
}

/// The bindings of one enrolment.
#[derive(Clone, Debug)]
pub struct Workspaces {
    file: PathBuf,
    forbidden: Forbidden,
}

impl Workspaces {
    /// The bindings in `enrolment_dir/workspaces.json`.
    #[must_use]
    pub fn open(enrolment_dir: &Path, forbidden: Forbidden) -> Self {
        Self {
            file: enrolment_dir.join(FILE),
            forbidden,
        }
    }

    /// Binds `path` to `project`, replacing its binding. `label` defaults to the directory's
    /// name; it is 1 to 64 printable characters.
    pub fn add(
        &self,
        project: &ProjectRef,
        path: &Path,
        label: Option<&str>,
    ) -> Result<Binding, Code> {
        let path = self.admit(path)?;
        let label = match label {
            Some(label) => label.to_owned(),
            None => path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .ok_or(Code::HelperPathRefused)?,
        };
        if label.is_empty()
            || label.chars().count() > LABEL_MAX
            || label.chars().any(char::is_control)
        {
            return Err(Code::HelperPathRefused);
        }
        let binding = Binding {
            project: project.clone(),
            git: path.join(".git").exists(),
            path,
            label,
        };
        let mut file = self.read()?;
        file.workspaces.retain(|row| row.project != *project);
        file.workspaces.push(binding.clone());
        self.write(&file)?;
        Ok(binding)
    }

    /// Every binding, as stored.
    pub fn list(&self) -> Result<Vec<Binding>, Code> {
        Ok(self.read()?.workspaces)
    }

    /// Removes `project`'s binding. `false` when there was none.
    pub fn remove(&self, project: &ProjectRef) -> Result<bool, Code> {
        let mut file = self.read()?;
        let before = file.workspaces.len();
        file.workspaces.retain(|row| row.project != *project);
        if file.workspaces.len() == before {
            return Ok(false);
        }
        self.write(&file)?;
        Ok(true)
    }

    /// The working directory bound to `project`. None bound is [`Code::HelperPathRefused`] here;
    /// `bma-runs` answers its own code before asking. The row is checked as if it were new.
    pub fn lookup(&self, project: &ProjectRef) -> Result<WorkDir, Code> {
        let row = self
            .read()?
            .workspaces
            .into_iter()
            .find(|row| row.project == *project)
            .ok_or(Code::HelperPathRefused)?;
        let path = self.admit(&row.path)?;
        if path != row.path {
            tracing::warn!("a bound path no longer resolves to itself");
            return Err(Code::HelperPathRefused);
        }
        Ok(WorkDir { path })
    }

    /// The canonical form of `path`, when it may be bound.
    fn admit(&self, path: &Path) -> Result<PathBuf, Code> {
        if !path.is_absolute() {
            return Err(Code::HelperPathRefused);
        }
        let real = std::fs::canonicalize(path).map_err(|_| Code::HelperPathRefused)?;
        if !real.is_dir() {
            return Err(Code::HelperPathRefused);
        }
        self.forbidden.check(&real)?;
        Ok(real)
    }

    fn read(&self) -> Result<File, Code> {
        match std::fs::read(&self.file) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| Code::HelperEnrolmentInvalid),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(File {
                version: 1,
                workspaces: Vec::new(),
            }),
            Err(_) => Err(Code::HelperEnrolmentInvalid),
        }
    }

    fn write(&self, file: &File) -> Result<(), Code> {
        let dir = self.file.parent().ok_or(Code::HelperEnrolmentInvalid)?;
        std::fs::create_dir_all(dir).map_err(|_| Code::HelperEnrolmentInvalid)?;
        let text = serde_json::to_vec_pretty(&File {
            version: 1,
            workspaces: file.workspaces.clone(),
        })
        .map_err(|_| Code::HelperEnrolmentInvalid)?;
        let staged = dir.join(format!(".{FILE}.{}", std::process::id()));
        std::fs::write(&staged, text).map_err(|_| Code::HelperEnrolmentInvalid)?;
        private(&staged);
        std::fs::rename(&staged, &self.file).map_err(|_| Code::HelperEnrolmentInvalid)
    }
}

#[cfg(unix)]
fn private(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).is_err() {
        tracing::warn!("workspaces.json mode could not be set to 0600");
    }
}

#[cfg(not(unix))]
fn private(_path: &Path) {}
