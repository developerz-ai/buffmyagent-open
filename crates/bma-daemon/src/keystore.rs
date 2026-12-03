//! Where an enrolment's three keys live, and the keys themselves.
//!
//! | Key | Account | Used for |
//! |---|---|---|
//! | identity (P-256 ECDSA) | `<org>/<helper>/identity` | signed REST calls, the `bmh_` token mint |
//! | vault (P-256 HPKE) | `<org>/<helper>/vault` | opening item wraps and messages sealed to this helper |
//! | filemac (32 bytes) | `<org>/<helper>/filemac` | the MAC of `enrolment.json`, `pins.json`, `gates.json`, `writers.json` |
//!
//! | Backend | When |
//! |---|---|
//! | [`OsKeys`]: Secret Service, Keychain, Credential Manager | the default |
//! | [`FileKeys`]: `keys.bin`, mode 0600 in the config directory | Linux with no Secret Service; once it exists it is used, so keys are read where they were written. `doctor` says so |
//! | [`MemoryKeys`] | tests |
//!
//! The OS backend reuses `bma-shim`'s platform glue (`OsKeystore`), whose entries live under its
//! service `buffmyagent`: each account is filed as `com.buffmyagent.helper/<account>`. Key bytes
//! are held in `Zeroizing` and no type here prints them.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_shim::Keystore;
use bma_types::Code;
use zeroize::Zeroizing;

pub use crate::keyfile::{FileKeys, KEYS_FILE};

/// The keystore service of the helper's keys.
pub const SERVICE: &str = "com.buffmyagent.helper";

/// Which backend holds the keys, for `doctor`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreKind {
    /// The operating system's keystore.
    Os,
    /// `keys.bin` in the config directory: no OS keystore answered.
    File,
    /// Process memory (tests).
    Memory,
}

impl StoreKind {
    /// One word for `doctor` and `status`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Os => "os",
            Self::File => "file",
            Self::Memory => "memory",
        }
    }
}

/// A store of small secrets by account. Calls may block: run them off the async threads.
pub trait KeyStore: Send + Sync {
    /// The bytes of `account`, `None` when there is no entry.
    ///
    /// # Errors
    ///
    /// `X_HELPER_KEYSTORE_UNAVAILABLE`.
    fn get(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, Code>;
    /// Writes `value`, replacing any.
    ///
    /// # Errors
    ///
    /// `X_HELPER_KEYSTORE_UNAVAILABLE`.
    fn put(&self, account: &str, value: &[u8]) -> Result<(), Code>;
    /// Removes the entry; no entry is not an error.
    ///
    /// # Errors
    ///
    /// `X_HELPER_KEYSTORE_UNAVAILABLE`.
    fn delete(&self, account: &str) -> Result<(), Code>;
    /// Which backend this is.
    fn kind(&self) -> StoreKind;
}

/// The OS keystore, through `bma-shim`'s glue.
pub struct OsKeys(bma_shim::OsKeystore);

impl OsKeys {
    /// Opens the system's store. Blocks: call it from `spawn_blocking`.
    ///
    /// # Errors
    ///
    /// `X_HELPER_KEYSTORE_UNAVAILABLE` when there is none.
    pub fn open() -> Result<Self, Code> {
        bma_shim::OsKeystore::open().map(Self)
    }
}

fn os_name(account: &str) -> String {
    format!("{SERVICE}/{account}")
}

impl KeyStore for OsKeys {
    fn get(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, Code> {
        let Some(text) = self.0.get(&os_name(account))? else {
            return Ok(None);
        };
        let bytes = URL_SAFE_NO_PAD
            .decode(text.as_bytes())
            .map_err(|_| Code::HelperKeystoreUnavailable)?;
        Ok(Some(Zeroizing::new(bytes)))
    }

    fn put(&self, account: &str, value: &[u8]) -> Result<(), Code> {
        let text = Zeroizing::new(URL_SAFE_NO_PAD.encode(value));
        self.0.set(&os_name(account), &text)
    }

    fn delete(&self, account: &str) -> Result<(), Code> {
        self.0.delete(&os_name(account))
    }

    fn kind(&self) -> StoreKind {
        StoreKind::Os
    }
}

/// Keys in process memory.
#[derive(Default)]
pub struct MemoryKeys(Mutex<HashMap<String, Zeroizing<Vec<u8>>>>);

impl KeyStore for MemoryKeys {
    fn get(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, Code> {
        let map = self.0.lock().map_err(|_| Code::HelperKeystoreUnavailable)?;
        Ok(map.get(account).cloned())
    }

    fn put(&self, account: &str, value: &[u8]) -> Result<(), Code> {
        let mut map = self.0.lock().map_err(|_| Code::HelperKeystoreUnavailable)?;
        map.insert(account.to_owned(), Zeroizing::new(value.to_vec()));
        Ok(())
    }

    fn delete(&self, account: &str) -> Result<(), Code> {
        let mut map = self.0.lock().map_err(|_| Code::HelperKeystoreUnavailable)?;
        map.remove(account);
        Ok(())
    }

    fn kind(&self) -> StoreKind {
        StoreKind::Memory
    }
}

/// The store the daemon reads: `keys.bin` when it exists in `config_dir`, else the OS keystore.
/// Blocks.
///
/// # Errors
///
/// `X_HELPER_KEYSTORE_UNAVAILABLE` when neither answers.
pub fn open(config_dir: &Path) -> Result<Arc<dyn KeyStore>, Code> {
    if config_dir.join(KEYS_FILE).exists() {
        return Ok(Arc::new(FileKeys::open(config_dir)?));
    }
    Ok(Arc::new(OsKeys::open()?))
}

/// The store a new enrolment writes to: [`open`], and on Linux with no OS keystore a new
/// `keys.bin`. Blocks.
///
/// # Errors
///
/// `X_HELPER_KEYSTORE_UNAVAILABLE` when no store can be used.
pub fn open_for_new(config_dir: &Path) -> Result<Arc<dyn KeyStore>, Code> {
    match open(config_dir) {
        Err(Code::HelperKeystoreUnavailable) if cfg!(target_os = "linux") => {
            tracing::warn!("no OS keystore answered: keeping keys in keys.bin, mode 0600");
            Ok(Arc::new(FileKeys::create(config_dir)?))
        }
        other => other,
    }
}

pub use crate::keys::{EnrolmentKeys, KeyKind, KeyMaterial, account};
