//! `local.json` and `grants.json` are sealed like `pins.json` and `gates.json`
//! (`bma_approval::sealed`): an HMAC-SHA256 under the enrolment's MAC key, and the SHA-256 of the
//! bytes last written anchored in the enrolment's `consumed.redb`. A file is believed only when
//! its MAC verifies and its bytes are the anchored ones.
//!
//! | On disk | Read as |
//! |---|---|
//! | no file, no anchor | nothing marked or granted ([`Read::Missing`]) |
//! | sealed, MAC good, bytes = anchor | the body |
//! | no seal, a bad MAC, bytes not the anchor (an older copy put back), file gone with an anchor | tampered: nothing marked or granted |
//! | a file, but no key registered for its enrolment | tampered (nothing can check it) |
//!
//! What this stops: a process that cannot read the MAC key cannot write a mark or a grant, and a
//! copy of an older, wider file put back reads as tampered. What it does not stop: a process
//! that can read the key. With the OS keystore that is the keystore's own rule; with `keys.bin`
//! (the fallback when no keystore answers) any process of this user can read it. Nor does it
//! stop a run before the `105/12` sandbox denies runs the config directory.
//!
//! The key and the ledger come from whoever opened the enrolment: the daemon registers its trust
//! files when it opens an enrolment, a command at the machine registers them after opening them
//! (the daemon must be stopped: the ledger has one writer), a test registers its own
//! ([`Keys`]). Readers keep their plain signatures (`LocalMarks::load(dir)`), and the registry
//! holds only a weak reference.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use bma_approval::consumed::Consumed;
use bma_approval::encoding::sha256_hex;
use bma_approval::sealed::{self, MacKey};

use crate::store::{WriteError, read_bounded};

/// The MAC key and the anchor ledger of one enrolment.
pub trait Seal: Send + Sync {
    /// The enrolment's file MAC key.
    fn key(&self) -> &MacKey;
    /// The enrolment's `consumed.redb`.
    fn ledger(&self) -> &Consumed;
}

/// A key and a ledger owned here: for a command at the machine or a test.
pub struct Keys {
    /// The MAC key.
    pub key: MacKey,
    /// The ledger.
    pub ledger: Consumed,
}

impl Seal for Keys {
    fn key(&self) -> &MacKey {
        &self.key
    }
    fn ledger(&self) -> &Consumed {
        &self.ledger
    }
}

type Registry = Mutex<HashMap<PathBuf, Weak<dyn Seal>>>;

fn registry() -> &'static Registry {
    static REGISTRY: std::sync::OnceLock<Registry> = std::sync::OnceLock::new();
    REGISTRY.get_or_init(Registry::default)
}

/// Registers `seal` for the enrolment in `dir`, as long as the caller keeps it alive.
pub fn register(dir: &Path, seal: &Arc<dyn Seal>) {
    let mut map = registry().lock().unwrap_or_else(PoisonError::into_inner);
    map.retain(|_, held| held.strong_count() > 0);
    map.insert(dir.to_path_buf(), Arc::downgrade(seal));
}

fn seal_for(dir: &Path) -> Option<Arc<dyn Seal>> {
    let map = registry().lock().unwrap_or_else(PoisonError::into_inner);
    map.get(dir).and_then(Weak::upgrade)
}

/// What reading a sealed file found.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Read {
    /// No file and no anchor.
    Missing,
    /// The verified body.
    Body(Vec<u8>),
    /// Anything in the module table's tampered rows.
    Tampered,
}

/// Reads `dir/name`, at most `max` bytes, per the module table.
pub(crate) fn read(dir: &Path, name: &str, max: u64) -> Read {
    let Ok(file) = read_bounded(&dir.join(name), max) else {
        return Read::Tampered;
    };
    let Some(seal) = seal_for(dir) else {
        return file.map_or(Read::Missing, |_| Read::Tampered);
    };
    let Ok(anchor) = seal.ledger().anchor(name) else {
        return Read::Tampered;
    };
    match (file, anchor) {
        (None, None) => Read::Missing,
        (Some(file), Some(anchor)) if sha256_hex(&file) == anchor => {
            sealed::open(seal.key(), &file).map_or(Read::Tampered, |body| Read::Body(body.to_vec()))
        }
        _ => Read::Tampered,
    }
}

/// Reads `dir/name`, a file sealed under the enrolment's key that has no anchor, at most `max`
/// bytes: [`Read::Tampered`] without a good MAC, or with no key to check it.
pub(crate) fn read_unanchored(dir: &Path, name: &str, max: u64) -> Read {
    match read_bounded(&dir.join(name), max) {
        Err(()) => Read::Tampered,
        Ok(None) => Read::Missing,
        Ok(Some(file)) => seal_for(dir)
            .and_then(|seal| sealed::open(seal.key(), &file).map(<[u8]>::to_vec))
            .map_or(Read::Tampered, Read::Body),
    }
}

/// Writes `body` to `dir/name` sealed, and moves its anchor from the bytes there now: refused
/// when the file is not the anchored one (never clobbered), or when no key is registered.
///
/// # Errors
///
/// [`WriteError::Unreadable`] for a tampered file or no key; the disk or the ledger refused.
pub(crate) fn write(dir: &Path, name: &str, body: &[u8]) -> Result<(), WriteError> {
    let seal = seal_for(dir).ok_or(WriteError::Unreadable)?;
    let path = dir.join(name);
    let bytes = sealed::seal(seal.key(), body);
    let write = || {
        let folder = sealed::Folder::of(&path).ok()?;
        crate::store::write_atomic(dir, name, &bytes)
            .and_then(|()| folder.sync())
            .ok()
            .map(|()| sha256_hex(&bytes))
    };
    let anchor = seal
        .ledger()
        .anchor(name)
        .map_err(|_| WriteError::Unreadable)?;
    match anchor {
        Some(anchor) => match seal.ledger().replace_anchored(name, &anchor, write) {
            Ok(true) => Ok(()),
            Ok(false) => Err(WriteError::Unreadable),
            Err(_) => Err(WriteError::Unreadable),
        },
        // A file with no anchor (a plain one from before) is tampered: never overwritten.
        None if path.exists() => Err(WriteError::Unreadable),
        None => {
            let anchored = write().filter(|sha| seal.ledger().set_anchor(name, sha).is_ok());
            if anchored.is_none() {
                // The first one, and it has no anchor: left there it would refuse every later write.
                let _ = std::fs::remove_file(&path);
            }
            anchored.map(|_| ()).ok_or(WriteError::Unreadable)
        }
    }
}

/// Opens `dir`'s ledger with `key` and registers both for the enrolment in `dir`: for a command
/// at the machine that holds the key, or a test. Keep the returned value alive while it is used.
///
/// # Errors
///
/// [`WriteError::Unreadable`] when the ledger cannot be opened (the daemon holds it).
pub fn open_in(dir: &Path, key: MacKey) -> Result<Arc<dyn Seal>, WriteError> {
    let ledger = bma_approval::store::TrustDir::new(dir)
        .consumed()
        .map_err(|_| WriteError::Unreadable)?;
    let seal: Arc<dyn Seal> = Arc::new(Keys { key, ledger });
    register(dir, &seal);
    Ok(seal)
}

/// A temporary enrolment directory with its own key and ledger, registered: for tests.
#[cfg(test)]
pub(crate) fn test_dir() -> (tempfile::TempDir, Arc<dyn Seal>) {
    let dir = tempfile::tempdir().unwrap_or_else(|_| std::process::abort());
    let seal = open_in(dir.path(), MacKey::new([7; 32])).unwrap_or_else(|_| std::process::abort());
    (dir, seal)
}

#[cfg(test)]
#[path = "seal_tests.rs"]
mod tests;
