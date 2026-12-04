//! The three files of this crate on disk: read bounded, written whole by atomic rename, mode
//! 0600. Only a person at the machine writes them (the commands in `bma-cli`), and the daemon
//! appends activity; no tunnel message reaches a writer.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};

/// Why a file was not written.
#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    /// The file is there but could not be read: fix or remove it first, it is never clobbered.
    #[error("the file could not be read: fix or remove it first")]
    Unreadable,
    /// The value is not one this file holds (a bad host, an unknown connection).
    #[error("not a connection id or an exact host")]
    Invalid,
    /// The disk refused.
    #[error("the file could not be written")]
    Io(#[from] io::Error),
}

/// Reads `path`: `Ok(None)` when missing, `Err(())` for a symlink, anything that is not a
/// regular file, a file over `max` bytes, or a read error.
pub(crate) fn read_bounded(path: &Path, max: u64) -> Result<Option<Vec<u8>>, ()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_file() || meta.len() > max => Err(()),
        Ok(_) => {
            let bytes = fs::read(path).map_err(|_| ())?;
            if bytes.len() as u64 > max {
                return Err(());
            }
            Ok(Some(bytes))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(()),
    }
}

/// Runs `edit` (a read, a change and a [`write_atomic`] of `dir/name`) holding an exclusive lock
/// on `dir/<name>.lock` (`File::lock`, released when the file closes), so two commands run at once
/// at the machine never lose one's change. The lock file holds nothing and is kept.
///
/// # Errors
///
/// The lock file could not be opened or locked; `edit`'s.
pub(crate) fn locked<T>(
    dir: &Path,
    name: &str,
    edit: impl FnOnce() -> Result<T, WriteError>,
) -> Result<T, WriteError> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let lock = options.open(dir.join(format!("{name}.lock")))?;
    lock.lock()?;
    let done = edit();
    drop(lock);
    done
}

static NEXT: AtomicU32 = AtomicU32::new(0);

/// Writes `bytes` to `dir/name`: a new temporary file in `dir` (mode 0600, created exclusively),
/// synced, then renamed over the old one. A reader sees the old file or the new, never a part.
///
/// # Errors
///
/// The disk refused; the old file is left as it was.
pub(crate) fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    let temp = dir.join(format!(
        ".{name}.{}.{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let written = options.open(&temp).and_then(|mut file| {
        file.write_all(bytes)?;
        file.sync_all()
    });
    let renamed = written.and_then(|()| fs::rename(&temp, dir.join(name)));
    if renamed.is_err() {
        let _ = fs::remove_file(&temp);
    }
    renamed
}

/// A host as a mark or an activity row holds it: lower case, 1 to 253 bytes of letters, digits,
/// `.`, `-` and `:` (an IPv6 literal). `None` for anything else, so no path, URL or space gets in.
#[must_use]
pub fn host_text(host: &str) -> Option<String> {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let ok = (1..=253).contains(&host.len())
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'));
    ok.then(|| host.to_ascii_lowercase())
}
