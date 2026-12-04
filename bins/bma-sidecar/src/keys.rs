//! The managed keyring and the clock.
//!
//! With a key service configured the keyring is the managed vault (`bma-managed`): an envelope
//! opens only when the key store's pointer names exactly it. Without one, [`NoKeyService`]
//! refuses every managed item with `X_SECRET_DECRYPT_FAILED`, so the sidecar serves secretless
//! calls only. A private-vault item never reaches either: `SidecarKeyring` answers
//! `X_HELPER_REQUIRED` first.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bma_resolve::{Clock, Keyring, ManagedKeys, Opened, SealedItem, SidecarKeyring};
use bma_types::Code;

/// No key service is configured: every managed item is refused.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoKeyService;

impl ManagedKeys for NoKeyService {
    fn open_managed(&self, _item: &SealedItem) -> Result<Opened, Code> {
        Err(Code::SecretDecryptFailed)
    }
}

/// The sidecar's [`Keyring`] over an owned managed vault. `SidecarKeyring` borrows its vault, so
/// this holds it and builds one per call: the executor needs `'static + Send + Sync`.
pub struct ManagedKeyring {
    keys: Arc<dyn ManagedKeys + Send + Sync>,
}

impl ManagedKeyring {
    /// A keyring over `keys`.
    #[must_use]
    pub fn new(keys: Arc<dyn ManagedKeys + Send + Sync>) -> Self {
        Self { keys }
    }
}

impl Keyring for ManagedKeyring {
    fn open(&self, item: &SealedItem) -> Result<Opened, Code> {
        SidecarKeyring::new(self.keys.as_ref()).open(item)
    }
}

/// Unix seconds from the system clock. A clock before 1970 reads 0.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs())
    }
}
