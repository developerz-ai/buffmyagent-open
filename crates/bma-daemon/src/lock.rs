//! The lock of a state directory: one daemon for each, whatever socket it was given. Every version
//! of the helper takes the same file, so it also says whether a daemon runs that listens somewhere
//! a command did not look.

use std::fs::{self, File, TryLockError};
use std::io;
use std::time::Duration;

use bma_types::Code;

use crate::state::{Layout, private_dir};

/// The lock file under the state directory.
const LOCK_FILE: &str = "daemon.lock";

/// How often a held lock is tried again, and how long after: a command that asks
/// ([`Layout::daemon_holds`]) holds it for an instant, a daemon for its life.
const TRIES: u32 = 10;
const PAUSE: Duration = Duration::from_millis(20);

impl Layout {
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
        for _ in 0..TRIES {
            if file.try_lock().is_ok() {
                return Ok(file);
            }
            std::thread::sleep(PAUSE);
        }
        Err(Code::HelperBusy)
    }

    /// Whether the process `pid` holds the lock, as the system's own list of locks says. False where
    /// there is no such list.
    #[cfg(target_os = "linux")]
    pub(crate) fn is_held_by(&self, pid: i32) -> bool {
        use std::os::unix::fs::MetadataExt;
        let Ok(lock) = fs::metadata(self.state_dir.join(LOCK_FILE)) else {
            return false;
        };
        // `1: FLOCK  ADVISORY  WRITE 4242 08:01:1234567 0 EOF`; one that waits has `->` after its
        // number. The device is left out: some file systems show another one here.
        let (pid, inode) = (pid.to_string(), lock.ino().to_string());
        fs::read_to_string("/proc/locks").is_ok_and(|locks| {
            locks.lines().any(|line| {
                let words: Vec<&str> = line.split_whitespace().collect();
                matches!(words[..], [_, "FLOCK", _, "WRITE", holder, file, ..]
                    if holder == pid && file.rsplit(':').next() == Some(&inode))
            })
        })
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    pub(crate) fn is_held_by(&self, _pid: i32) -> bool {
        false
    }

    /// Whether a daemon holds the lock now; `None` when that cannot be told. Makes no file.
    #[must_use]
    pub fn daemon_holds(&self) -> Option<bool> {
        let path = self.state_dir.join(LOCK_FILE);
        // Looked at first: to open a pipe waits for whoever writes into it.
        match fs::metadata(&path) {
            Ok(meta) if meta.is_file() => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Some(false),
            _ => return None,
        }
        let file = File::open(&path).ok()?;
        match file.try_lock_shared() {
            Ok(()) => Some(false),
            Err(TryLockError::WouldBlock) => Some(true),
            Err(TryLockError::Error(_)) => None,
        }
    }
}
