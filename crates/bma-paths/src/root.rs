//! [`ContainedRoot`]: the one way the helper writes, removes or lists under `.claude`.
//!
//! `open` holds the base directory by descriptor and checks the class root. Every later call
//! checks its relative path whole, then walks again from the base descriptor, one component at
//! a time without following links, so a directory swapped for a symlink since the last call is
//! refused rather than followed.

use std::ffi::OsStr;
use std::path::Path;

use crate::Refusal;
use crate::classes::{self, PathClass, Rel, Target};
#[cfg(unix)]
use crate::classes::{MAX_FILE_BYTES, Rule};
use crate::refused;
use crate::scan::Finding;
#[cfg(unix)]
use crate::scan::scan;

/// Taken by every write of this process: two writes never count the same room.
#[cfg(unix)]
static WRITES: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// What `write` does with a file the scan flagged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Flagged {
    /// Write nothing and return the findings: the default (`bma-library` decides).
    #[default]
    Hold,
    /// Write anyway and return the findings.
    Write,
}

/// What `write` did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Written {
    /// False when the file was flagged and held.
    pub written: bool,
    /// What the scan found, empty for a clean file.
    pub findings: Vec<Finding>,
}

/// A class root under a base directory the machine named. No frame can supply `base`.
#[derive(Debug)]
pub struct ContainedRoot {
    #[cfg(unix)]
    base: std::os::fd::OwnedFd,
    class: PathClass,
}

impl ContainedRoot {
    /// The class of this root.
    #[must_use]
    pub fn class(&self) -> PathClass {
        self.class
    }
}

#[cfg(unix)]
impl ContainedRoot {
    /// Opens `base` (its last component must not be a symlink) and creates or checks the class
    /// root under it, refusing a symlinked `.claude`, `skills` or `agents`.
    pub fn open(base: &Path, class: PathClass) -> Result<Self, Refusal> {
        let root = Self {
            base: crate::nofollow::open_base(base)?,
            class,
        };
        root.class_root()?;
        Ok(root)
    }

    /// Writes `bytes` at `rel`, creating the directories between, atomically. Text is scanned
    /// first; a flagged file is held unless `flagged` is [`Flagged::Write`].
    pub fn write(
        &self,
        rel: impl AsRef<OsStr>,
        bytes: &[u8],
        flagged: Flagged,
    ) -> Result<Written, Refusal> {
        use std::os::fd::AsFd;

        let rel = self.parse(rel.as_ref(), Target::File)?;
        if bytes.len() > MAX_FILE_BYTES {
            return Err(refused(Rule::FileSize, "path"));
        }
        let findings = scan(bytes);
        if !findings.is_empty() && flagged == Flagged::Hold {
            return Ok(Written {
                written: false,
                findings,
            });
        }
        // One write at a time in this process: the counts below hold until the rename.
        let _turn = WRITES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let root = self.class_root()?;
        let (dirs, file) = split_last(&rel)?;
        let (unit_dirs, inner_dirs) = dirs
            .split_at_checked(rel.unit)
            .ok_or_else(|| refused(Rule::Shape, "path"))?;
        crate::bounds::admit(root.as_fd(), unit_dirs, inner_dirs, file)?;
        let unit = crate::nofollow::ensure_chain(root.as_fd(), unit_dirs, "path")?;
        let dir = crate::nofollow::ensure_chain(unit.as_fd(), inner_dirs, "path")?;
        crate::atomic::write_file(dir.as_fd(), file, bytes)?;
        Ok(Written {
            written: true,
            findings,
        })
    }

    /// Removes the file, or the skill directory with all under it, at `rel`. Answers whether
    /// anything was there. A symlink is removed as an entry; its target is never touched.
    pub fn remove(&self, rel: impl AsRef<OsStr>) -> Result<bool, Refusal> {
        use std::os::fd::AsFd;

        let rel = self.parse(rel.as_ref(), Target::Entry)?;
        let root = self.class_root()?;
        let (dirs, last) = split_last(&rel)?;
        match crate::nofollow::open_chain(root.as_fd(), &dirs, "path")? {
            Some(dir) => crate::tree::remove_entry(dir.as_fd(), last),
            None => Ok(false),
        }
    }

    /// The relative paths of the regular files under this root that this root could write,
    /// sorted. Symlinks, hidden files and names a write would refuse are left out.
    pub fn list(&self) -> Result<Vec<String>, Refusal> {
        use std::os::fd::AsFd;

        let root = self.class_root()?;
        let all = crate::tree::regular_files(root.as_fd(), "")?;
        Ok(all
            .into_iter()
            .filter(|path| classes::parse(self.class, OsStr::new(path), Target::File).is_ok())
            .collect())
    }

    /// Walks from the base to the class root, creating what is missing, without following.
    fn class_root(&self) -> Result<std::os::fd::OwnedFd, Refusal> {
        use std::os::fd::AsFd;

        let names = self.class.root();
        let claude = crate::nofollow::ensure_chain(self.base.as_fd(), &names[..1], ".claude")?;
        crate::nofollow::ensure_chain(claude.as_fd(), &names[1..], "class")
    }
}

#[cfg(not(unix))]
impl ContainedRoot {
    /// Not on this platform yet: every component needs a reparse-point check first.
    pub fn open(_base: &Path, _class: PathClass) -> Result<Self, Refusal> {
        Err(Refusal::from(bma_types::Code::HelperUnsupported).with_meta("rule", "platform"))
    }

    /// Unreachable: `open` refuses on this platform.
    pub fn write(
        &self,
        rel: impl AsRef<OsStr>,
        _bytes: &[u8],
        _flagged: Flagged,
    ) -> Result<Written, Refusal> {
        self.parse(rel.as_ref(), Target::File)?;
        Err(Refusal::from(bma_types::Code::HelperUnsupported))
    }

    /// Unreachable: `open` refuses on this platform.
    pub fn remove(&self, rel: impl AsRef<OsStr>) -> Result<bool, Refusal> {
        self.parse(rel.as_ref(), Target::Entry)?;
        Err(Refusal::from(bma_types::Code::HelperUnsupported))
    }

    /// Unreachable: `open` refuses on this platform.
    pub fn list(&self) -> Result<Vec<String>, Refusal> {
        Err(Refusal::from(bma_types::Code::HelperUnsupported))
    }
}

impl ContainedRoot {
    fn parse(&self, rel: &OsStr, target: Target) -> Result<Rel, Refusal> {
        classes::parse(self.class, rel, target).map_err(|rule| refused(rule, "path"))
    }
}

/// The directories and the last name of a checked path.
#[cfg(unix)]
fn split_last(rel: &Rel) -> Result<(Vec<&str>, &str), Refusal> {
    let parts: Vec<&str> = rel.parts.iter().map(String::as_str).collect();
    match parts.split_last() {
        Some((last, dirs)) => Ok((dirs.to_vec(), *last)),
        None => Err(refused(Rule::Empty, "path")),
    }
}
