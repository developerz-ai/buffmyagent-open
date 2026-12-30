//! [`FileKeys`]: `keys.bin`, the headless fallback when no OS keystore answers on Linux.
//!
//! One JSON object `{ "v": 1, "keys": { "<account>": "<base64url>" } }`, mode 0600, replaced by
//! writing a fresh sibling and renaming it over. The file holds key material in the clear on
//! disk, protected only by its mode and the user's account: `doctor` says so, and the OS keystore
//! is always tried first for a new enrolment. Every read and write holds a lock on the sibling
//! `keys.bin.lock` (`flock`), so two processes (the daemon and `enroll`) never lose a write, and
//! each write goes through `keys.bin.tmp`, which only the lock holder writes; stale `keys.bin.*.tmp`
//! a crashed writer left are removed when the lock is taken.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_types::Code;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::keystore::{KeyStore, StoreKind};

/// The file name in the config directory.
pub const KEYS_FILE: &str = "keys.bin";

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    v: u8,
    keys: BTreeMap<String, String>,
}

impl Drop for Body {
    fn drop(&mut self) {
        for value in self.keys.values_mut() {
            zeroize::Zeroize::zeroize(value);
        }
    }
}

/// `keys.bin`.
pub struct FileKeys {
    path: PathBuf,
    lock: Mutex<()>,
}

fn unavailable<E>(_: E) -> Code {
    Code::HelperKeystoreUnavailable
}

impl FileKeys {
    /// The existing `keys.bin` in `config_dir`.
    ///
    /// # Errors
    ///
    /// `X_HELPER_KEYSTORE_UNAVAILABLE` when there is none, or it is readable by anyone else.
    pub fn open(config_dir: &Path) -> Result<Self, Code> {
        let path = config_dir.join(KEYS_FILE);
        check_mode(&path)?;
        Ok(Self {
            path,
            lock: Mutex::new(()),
        })
    }

    /// `keys.bin` in `config_dir`, created empty when missing.
    ///
    /// # Errors
    ///
    /// `X_HELPER_KEYSTORE_UNAVAILABLE` when it cannot be written.
    pub fn create(config_dir: &Path) -> Result<Self, Code> {
        // The first headless enrolment: nothing exists yet.
        crate::state::private_dir(config_dir).map_err(unavailable)?;
        let keys = Self {
            path: config_dir.join(KEYS_FILE),
            lock: Mutex::new(()),
        };
        {
            let _held = keys.hold()?;
            if !keys.path.exists() {
                keys.write(&Body {
                    v: 1,
                    keys: BTreeMap::new(),
                })?;
            }
        }
        check_mode(&keys.path)?;
        Ok(keys)
    }

    /// This process's lock, then the lock every process takes on `keys.bin.lock`.
    fn hold(&self) -> Result<(std::sync::MutexGuard<'_, ()>, fs::File), Code> {
        let local = self.lock.lock().map_err(unavailable)?;
        let mut options = fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options
            .open(self.path.with_extension("bin.lock"))
            .map_err(unavailable)?;
        file.lock().map_err(unavailable)?;
        self.sweep_stale();
        Ok((local, file))
    }

    /// Under the lock: removes `keys.bin.*.tmp` a crashed writer left (regular files only; a
    /// link in their place is left alone and never followed).
    fn sweep_stale(&self) {
        let Some(dir) = self.path.parent() else {
            return;
        };
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let stale = name.starts_with("keys.bin.") && name.ends_with(".tmp");
            let file = fs::symlink_metadata(entry.path()).is_ok_and(|meta| meta.is_file());
            if stale && file {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    fn read(&self) -> Result<Body, Code> {
        let bytes = Zeroizing::new(fs::read(&self.path).map_err(unavailable)?);
        let body: Body = serde_json::from_slice(&bytes).map_err(unavailable)?;
        if body.v != 1 {
            return Err(Code::HelperKeystoreUnavailable);
        }
        Ok(body)
    }

    fn write(&self, body: &Body) -> Result<(), Code> {
        let bytes = Zeroizing::new(serde_json::to_vec(body).map_err(unavailable)?);
        // One fixed temporary name: only the lock holder writes it.
        write_via(&self.path, &self.path.with_extension("bin.tmp"), &bytes).map_err(unavailable)
    }

    fn change(&self, edit: impl FnOnce(&mut Body)) -> Result<(), Code> {
        let _held = self.hold()?;
        let mut body = self.read()?;
        edit(&mut body);
        self.write(&body)
    }
}

impl KeyStore for FileKeys {
    fn get(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, Code> {
        let _held = self.hold()?;
        let body = self.read()?;
        body.keys
            .get(account)
            .map(|text| {
                URL_SAFE_NO_PAD
                    .decode(text.as_bytes())
                    .map(Zeroizing::new)
                    .map_err(unavailable)
            })
            .transpose()
    }

    fn put(&self, account: &str, value: &[u8]) -> Result<(), Code> {
        let text = URL_SAFE_NO_PAD.encode(value);
        self.change(|body| {
            body.keys.insert(account.to_owned(), text);
        })
    }

    fn delete(&self, account: &str) -> Result<(), Code> {
        self.change(|body| {
            if let Some(mut gone) = body.keys.remove(account) {
                zeroize::Zeroize::zeroize(&mut gone);
            }
        })
    }

    fn kind(&self) -> StoreKind {
        StoreKind::File
    }

    fn holds_any(&self) -> Option<bool> {
        let _held = self.hold().ok()?;
        self.read().ok().map(|body| !body.keys.is_empty())
    }
}

/// Refuses a key file anyone but the owner can read or write.
fn check_mode(path: &Path) -> Result<(), Code> {
    let meta = fs::symlink_metadata(path).map_err(unavailable)?;
    if !meta.is_file() {
        return Err(Code::HelperKeystoreUnavailable);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o077 != 0 || meta.uid() != rustix::process::getuid().as_raw() {
            tracing::warn!("keys.bin is open to others: refusing it");
            return Err(Code::HelperKeystoreUnavailable);
        }
    }
    Ok(())
}

/// Writes `bytes` to `path` mode 0600 through a fresh sibling and a rename: never follows a link
/// planted at the sibling, never inherits another file's mode.
///
/// # Errors
///
/// The disk refused.
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".{}.{n}.tmp", std::process::id()));
    write_via(path, &path.with_file_name(name), bytes)
}

/// [`write_private`] through the temporary file `temporary`, removed first if it is there.
///
/// # Errors
///
/// The disk refused.
pub fn write_via(path: &Path, temporary: &Path, bytes: &[u8]) -> io::Result<()> {
    match fs::remove_file(temporary) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let folder = bma_approval::sealed::Folder::of(path)?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(temporary, path)?;
    folder.sync()
}
