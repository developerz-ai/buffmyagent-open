//! Opening a candidate for the test call (plan 104 slice 27, point 12; `POST /v1/vault/test`): a
//! person tests a value before the app activates it, so the envelope under test may be the one
//! the pointer names or the candidate of the next version.
//!
//! Only the test route's executor holds a keyring that calls this, for the one envelope it was
//! made for. Every other call opens through [`bma_resolve::ManagedKeys::open_managed`], which
//! refuses anything but the active version, so nothing else can use a candidate.

use bma_resolve::{Opened, SealedItem, VaultKind};
use bma_types::Code;
use bma_vault::managed::{ManagedAddress, PointerState, open_envelope, peek_envelope};

use crate::ManagedVault;
use crate::names::{abandoned_object, not_custody};

impl ManagedVault {
    /// Opens `item` when it is the active version of its secret or a live candidate of the next
    /// one. A candidate must authenticate under its own candidate data key.
    ///
    /// # Errors
    ///
    /// `X_HELPER_REQUIRED` for a private item; `X_SECRET_REFERENCE_INVALID` for an id of OAuth
    /// custody; `X_SECRET_REVOKED` for a destroyed secret, an older version, a version further
    /// ahead than the next one, or an abandoned candidate; `X_SECRET_DECRYPT_FAILED` when the
    /// candidate's key is gone or the envelope does not open under it.
    pub fn open_for_test(&self, item: &SealedItem) -> Result<Opened, Code> {
        if item.vault != VaultKind::Managed {
            return Err(Code::HelperRequired);
        }
        let address = ManagedAddress {
            org: item.address.org,
            secret: item.address.item,
            version: item.address.version,
        };
        not_custody(address.secret)?;
        let header = peek_envelope(&item.ciphertext)?;
        if header.aad.address != address {
            return Err(Code::SecretDecryptFailed);
        }
        let next = match self.read_pointer(address.org, address.secret)? {
            None => 1,
            Some((pointer, _)) if pointer.state == PointerState::Destroyed => {
                return Err(Code::SecretRevoked);
            }
            Some((pointer, _)) if pointer.version == address.version => {
                let plain = self.open_plain(&address, &item.ciphertext, true)?;
                return Ok(crate::open::opened(plain));
            }
            Some((pointer, _)) => pointer.version.saturating_add(1),
        };
        if address.version != next {
            return Err(Code::SecretRevoked);
        }
        let abandoned = abandoned_object(&address, &header.dk_id);
        if self.store.get(&abandoned)?.is_some() {
            return Err(Code::SecretRevoked);
        }
        let data_key = self.load_data_key(&address, &header.dk_id)?;
        open_envelope(&item.ciphertext, &address, &data_key).map(crate::open::opened)
    }
}
