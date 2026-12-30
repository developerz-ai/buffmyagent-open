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

    /// Whether the process `pid` holds the lock, for one that is held ([`Layout::daemon_holds`]), as
    /// the system's own list of locks says. `None` where there is no such list, or it is not in it.
    #[cfg(target_os = "linux")]
    pub(crate) fn is_held_by(&self, pid: i32) -> Option<bool> {
        use std::os::unix::fs::MetadataExt;
        let lock = fs::metadata(self.state_dir.join(LOCK_FILE)).ok()?;
        let (major, minor) = (rustix::fs::major(lock.dev()), rustix::fs::minor(lock.dev()));
        let device = format!("{major:02x}:{minor:02x}");
        holds(
            &fs::read_to_string("/proc/locks").ok()?,
            &device,
            lock.ino(),
            pid,
        )
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    pub(crate) fn is_held_by(&self, _pid: i32) -> Option<bool> {
        None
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

/// Whether `pid` holds the lock on the file numbered `inode` of `device`, which somebody holds, by
/// the lines of `/proc/locks`: `1: FLOCK  ADVISORY  WRITE 4242 08:01:1234567 0 EOF`, with `->` after
/// the number for one that waits. Some file systems (btrfs) are listed with another device than a
/// program is told. Then every lock on that number, on whatever disk, has to be this process's: ours
/// is among them.
#[cfg(target_os = "linux")]
fn holds(locks: &str, device: &str, inode: u64, pid: i32) -> Option<bool> {
    let (inode, pid) = (inode.to_string(), pid.to_string());
    let on_number: Vec<(&str, bool)> = locks
        .lines()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            let [_, "FLOCK", _, "WRITE", holder, file, ..] = words[..] else {
                return None;
            };
            let (on, number) = file.rsplit_once(':')?;
            (number == inode).then_some((on, holder == pid))
        })
        .collect();
    if let Some((_, is_it)) = on_number.iter().find(|(on, _)| *on == device) {
        return Some(*is_it);
    }
    (!on_number.is_empty()).then(|| on_number.iter().all(|(_, is_it)| *is_it))
}

#[cfg(all(test, target_os = "linux"))]
#[path = "lock_tests.rs"]
mod tests;
