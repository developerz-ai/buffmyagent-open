//! The log files on disk: where they are, how they rotate, how they are opened.
//!
//! | Path | Holds |
//! |---|---|
//! | `<state>/<org-slug>/logs/helper.log` | the lines of one enrolment, newest file |
//! | `<state>/<org-slug>/logs/helper.log.1` … `.4` | older lines, `.4` the oldest |
//! | `<state>/logs/helper.log` (and `.1` …) | lines that name no enrolment: start, stop, a panic |
//!
//! Each file is at most [`Limits::file_bytes`], [`Limits::files`] of them in all, mode 0600 in a
//! 0700 directory. A file is opened without following a link and only when it is a regular file:
//! a link planted in its place is never written through.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// The directory of every enrolment's logs, under its state directory.
pub const LOGS_DIR: &str = "logs";
/// The newest file's name.
pub const FILE: &str = "helper.log";

/// Sizes of the rotation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most bytes in one file.
    pub file_bytes: u64,
    /// Files kept, the newest included.
    pub files: usize,
}

impl Default for Limits {
    /// 10 MiB by 5 files.
    fn default() -> Self {
        Self {
            file_bytes: 10 * 1024 * 1024,
            files: 5,
        }
    }
}

/// The logs directory of `slug` under `state_dir`, or of the daemon itself for `None`.
#[must_use]
pub fn logs_dir(state_dir: &Path, slug: Option<&str>) -> PathBuf {
    match slug {
        Some(slug) => state_dir.join(slug).join(LOGS_DIR),
        None => state_dir.join(LOGS_DIR),
    }
}

/// The files of `dir` in rotation order, newest first: `helper.log`, `helper.log.1`, …
#[must_use]
pub fn rotation(dir: &Path, limits: Limits) -> Vec<PathBuf> {
    (0..limits.files.max(1))
        .map(|n| match n {
            0 => dir.join(FILE),
            n => dir.join(format!("{FILE}.{n}")),
        })
        .collect()
}

/// Opens `path` for reading without following a link. A link, a directory or a device is refused.
///
/// # Errors
///
/// Not found, a link, or not a regular file.
pub fn open_read(path: &Path) -> io::Result<File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    no_follow(&mut options);
    let file = options.open(path)?;
    regular(file)
}

fn regular(file: File) -> io::Result<File> {
    if file.metadata()?.is_file() {
        Ok(file)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ))
    }
}

#[cfg(unix)]
fn no_follow(options: &mut fs::OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC;
    options.custom_flags(i32::try_from(flags.bits()).unwrap_or(0));
}

#[cfg(not(unix))]
fn no_follow(_options: &mut fs::OpenOptions) {}

/// Creates `dir` mode 0700 when missing; refuses a link or a file in its place.
///
/// # Errors
///
/// The disk refused, or `dir` is not a directory.
pub fn private_dir(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a directory",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let builder = fs::DirBuilder::new();
            #[cfg(unix)]
            let builder = {
                let mut builder = builder;
                std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
                builder
            };
            builder.create(dir)
        }
        Err(error) => Err(error),
    }
}

/// One rotating file. Not shared between processes: only the daemon writes.
pub struct Rotating {
    dir: PathBuf,
    limits: Limits,
    file: Option<File>,
    size: u64,
}

impl Rotating {
    /// The rotation in `dir`. Nothing is opened until the first line.
    #[must_use]
    pub fn new(dir: PathBuf, limits: Limits) -> Self {
        Self {
            dir,
            limits,
            file: None,
            size: 0,
        }
    }

    /// Appends one whole line (it ends with `\n`), rotating first when it would not fit.
    ///
    /// # Errors
    ///
    /// The disk refused, or the file is a link or not a regular file.
    pub fn write_line(&mut self, line: &[u8]) -> io::Result<()> {
        let len = u64::try_from(line.len()).unwrap_or(u64::MAX);
        if self.file.is_none() {
            self.open()?;
        }
        if self.size > 0 && self.size.saturating_add(len) > self.limits.file_bytes {
            self.rotate()?;
            self.open()?;
        }
        let Some(file) = self.file.as_mut() else {
            return Err(io::Error::other("log file not open"));
        };
        file.write_all(line)?;
        self.size = self.size.saturating_add(len);
        Ok(())
    }

    fn open(&mut self) -> io::Result<()> {
        private_dir(&self.dir)?;
        let mut options = fs::OpenOptions::new();
        options.append(true).create(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        no_follow(&mut options);
        let file = regular(options.open(self.dir.join(FILE))?)?;
        self.size = file.metadata()?.len();
        self.file = Some(file);
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.file = None;
        let files = rotation(&self.dir, self.limits);
        for pair in files.windows(2).rev() {
            match fs::rename(&pair[0], &pair[1]) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                _ => {}
            }
        }
        if files.len() == 1 {
            fs::remove_file(&files[0])?;
        }
        self.size = 0;
        Ok(())
    }
}
