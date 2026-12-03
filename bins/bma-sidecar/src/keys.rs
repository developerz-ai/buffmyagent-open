//! The managed keyring and the clock.
//!
//! The key service that unwraps managed data keys is slice 25 and is not built. Until it lands,
//! [`NoKeyService`] refuses every managed item with `X_SECRET_DECRYPT_FAILED`, so the sidecar
//! serves secretless calls only. A private-vault item never reaches it: `SidecarKeyring` answers
//! `X_HELPER_REQUIRED` first.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bma_resolve::{Clock, Keyring, ManagedKeys, SealedItem, SidecarKeyring};
use bma_types::Code;
use bma_vault::ItemKey;

/// No key service is configured: every managed item is refused.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoKeyService;

impl ManagedKeys for NoKeyService {
    fn data_key(&self, _item: &SealedItem) -> Result<ItemKey, Code> {
        Err(Code::SecretDecryptFailed)
    }
}

/// The sidecar's [`Keyring`] over an owned key service. `SidecarKeyring` borrows its service,
/// so this holds the service and builds one per call: the executor needs `'static + Send + Sync`.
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
    fn item_key(&self, item: &SealedItem) -> Result<ItemKey, Code> {
        SidecarKeyring::new(self.keys.as_ref()).item_key(item)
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
