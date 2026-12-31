//! The writers of `stdio.json`, for `buffmyagent stdio` at the machine only: no message type
//! reaches them. Each reads the file, changes one thing, seals it under the enrolment's key
//! (`bma_approval::file_keys`: none installed, nothing is written) and writes it whole by atomic rename
//! (a new file, mode 0600, synced, then renamed over the old one). A file that does not read is
//! never clobbered; a value that is not valid is never written. The read, the edit and the write
//! run under an exclusive lock on `.stdio.json.lock` beside it, so two writers at once never lose
//! each other's change (a removed approval never comes back).

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use bma_sandbox::Open;
use bma_types::ConnectionId;

use crate::local::{Allowed, Approval, File, Read, STDIO_FILE, read};
use crate::pin::{Runner, is_absolute_plain};

/// Why `stdio.json` was not written.
#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    /// The file is there but could not be read, or was not sealed by this helper: remove it
    /// first.
    #[error("stdio.json could not be read or was not sealed by this helper: remove it first")]
    Unreadable,
    /// The pin, path or name is not one a server may run with.
    #[error("not an exact pin, an absolute directory or an allowed variable name")]
    Invalid,
    /// No key of this enrolment is at hand to seal the file.
    #[error("the enrolment's keys could not be read: stdio.json is sealed under them")]
    NoKey,
    /// It is no longer as the person saw it when they were asked.
    #[error("it was changed meanwhile")]
    Changed,
    /// The disk refused.
    #[error("stdio.json could not be written")]
    Io(#[from] io::Error),
}

pub(crate) fn change(dir: &Path, edit: impl FnOnce(&mut File) -> bool) -> Result<bool, WriteError> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let lock = options.open(dir.join(format!(".{STDIO_FILE}.lock")))?;
    lock.lock()?;
    let key = bma_approval::file_keys::for_dir(dir).ok_or(WriteError::NoKey)?;
    let mut file = match read(dir).map_err(|()| WriteError::Unreadable)? {
        Read::Missing => File::default(),
        Read::Sealed(file) => file,
        Read::Tampered => return Err(WriteError::Unreadable),
    };
    let folder = bma_approval::sealed::Folder::of(&dir.join(STDIO_FILE))?;
    if !edit(&mut file) {
        // So already, perhaps by a change whose folder the disk refused to sync: not said before it
        // stays.
        folder.sync()?;
        return Ok(false);
    }
    let mut bytes = serde_json::to_vec_pretty(&file).map_err(|_| WriteError::Invalid)?;
    bytes.push(b'\n');
    write_atomic(dir, &bma_approval::sealed::seal(&key, &bytes))?;
    folder.sync()?;
    Ok(true)
}

/// Turns `runner` on or off. `false` when it already was.
///
/// # Errors
///
/// [`WriteError`].
pub fn set_runner(dir: &Path, runner: Runner, on: bool) -> Result<bool, WriteError> {
    change(dir, |file| {
        let held = file.runners.contains(&runner);
        match (on, held) {
            (true, false) => file.runners.push(runner),
            (false, true) => file.runners.retain(|r| *r != runner),
            _ => return false,
        }
        true
    })
}

/// Approves `approval` for its connection. `false` when the same approval is already there.
///
/// # Errors
///
/// [`WriteError::Invalid`] for a pin that is not exact, an argument the pin refuses, or a
/// variable name a server may not be given; else [`WriteError`].
pub fn add_pin(dir: &Path, approval: &Approval) -> Result<bool, WriteError> {
    if !approval.valid() {
        return Err(WriteError::Invalid);
    }
    change(dir, |file| {
        if file.pins.contains(approval) {
            return false;
        }
        file.pins.push(approval.clone());
        true
    })
}

/// Lists `registry` (`host[:port]`, as an image names it) as a docker registry on the person's
/// network that a pin may name. `false` when it already was.
///
/// # Errors
///
/// [`WriteError::Invalid`] for a value that is not a registry part; else [`WriteError`].
pub fn add_registry(dir: &Path, registry: &str) -> Result<bool, WriteError> {
    let probe = format!("{registry}/x/y");
    if crate::names::docker_registry(&probe) != Some(registry)
        || !crate::names::is_docker_image(&probe)
    {
        return Err(WriteError::Invalid);
    }
    change(dir, |file| {
        if file.registries.iter().any(|listed| listed == registry) {
            return false;
        }
        file.registries.push(registry.to_owned());
        true
    })
}

/// Stops listing `registry`. `false` when it was not listed.
///
/// # Errors
///
/// [`WriteError`].
pub fn remove_registry(dir: &Path, registry: &str) -> Result<bool, WriteError> {
    change(dir, |file| {
        let before = file.registries.len();
        file.registries.retain(|listed| listed != registry);
        file.registries.len() != before
    })
}

/// Writes an exception the person made. `false` when it is there already. An earlier one for the
/// same path is replaced, also when only the place it leads to is another by now.
///
/// # Errors
///
/// [`WriteError::Invalid`] for a path that is not absolute, has a `..` in it or is no text; else
/// [`WriteError`].
pub fn allow(dir: &Path, allowed: Allowed) -> Result<bool, WriteError> {
    let plain = |path: &Path| path.to_str().is_some_and(is_absolute_plain);
    let places = [allowed.what.path(), allowed.led.as_deref()];
    if !places.into_iter().flatten().all(plain) {
        return Err(WriteError::Invalid);
    }
    change(dir, |file| {
        if file.reach.contains(&allowed) {
            return false;
        }
        file.reach
            .retain(|each| !same_place(each, allowed.connection, allowed.what.path()));
        file.reach.push(allowed);
        true
    })
}

fn same_place(allowed: &Allowed, connection: ConnectionId, path: Option<&Path>) -> bool {
    allowed.connection == connection && allowed.what.path() == path
}

/// Closes `path` for the server of `connection` again, or with none takes back that it may make
/// sockets of its own. `false` when that was not allowed.
///
/// # Errors
///
/// [`WriteError`].
pub fn disallow(
    dir: &Path,
    connection: ConnectionId,
    path: Option<&Path>,
) -> Result<bool, WriteError> {
    change(dir, |file| {
        let before = file.reach.len();
        file.reach
            .retain(|each| !same_place(each, connection, path));
        file.reach.len() != before
    })
}

/// Records what the person agreed to on this machine: that `open` stays open, or, with
/// `unprotected`, that servers run although nothing holds. `false` when they already had.
///
/// # Errors
///
/// [`WriteError`].
pub fn agree(dir: &Path, open: &[Open], unprotected: bool) -> Result<bool, WriteError> {
    change(dir, |file| {
        if file.agreed == open && file.unprotected == unprotected {
            return false;
        }
        file.agreed = open.to_vec();
        file.unprotected = unprotected;
        true
    })
}

/// Removes every approval of `connection`. `false` when there was none.
///
/// # Errors
///
/// [`WriteError`].
pub fn remove_pins(dir: &Path, connection: ConnectionId) -> Result<bool, WriteError> {
    change(dir, |file| {
        let before = file.pins.len();
        file.pins
            .retain(|approval| approval.connection != connection);
        file.pins.len() != before
    })
}

/// Lists `path` as a directory `binary` pins may sit under.
///
/// # Errors
///
/// [`WriteError::Invalid`] for a path that is not an absolute, existing directory; else
/// [`WriteError`].
pub fn add_binary_dir(dir: &Path, path: &Path) -> Result<bool, WriteError> {
    if !path.is_absolute() || !path.is_dir() {
        return Err(WriteError::Invalid);
    }
    let path = std::fs::canonicalize(path).map_err(|_| WriteError::Invalid)?;
    change(dir, |file| {
        if file.binary_dirs.contains(&path) {
            return false;
        }
        file.binary_dirs.push(path);
        true
    })
}

/// Stops listing `path`. `false` when it was not listed.
///
/// # Errors
///
/// [`WriteError`].
pub fn remove_binary_dir(dir: &Path, path: &Path) -> Result<bool, WriteError> {
    let path: PathBuf = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    change(dir, |file| {
        let before = file.binary_dirs.len();
        file.binary_dirs.retain(|listed| *listed != path);
        file.binary_dirs.len() != before
    })
}

static NEXT: AtomicU32 = AtomicU32::new(0);

fn write_atomic(dir: &Path, bytes: &[u8]) -> io::Result<()> {
    let temp = dir.join(format!(
        ".{STDIO_FILE}.{}.{}",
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
    let renamed = written.and_then(|()| std::fs::rename(&temp, dir.join(STDIO_FILE)));
    if renamed.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    renamed
}
