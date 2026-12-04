//! The display text of a sealed form (plan 104 slice 27, point 5; `POST /v1/vault/display`): the
//! last 4 characters of each `token` field of 20 characters or more, and nothing else.
//!
//! The sidecar cannot know who asks: the app asserts that a signed-in person who manages the
//! connection does. What the sidecar checks is what it can: the display envelope opens only for
//! the org, secret and version it was sealed for, only under that version's data key, and only
//! while the pointer names that version. So a compromised app can read these characters of an
//! active secret, and nothing more of any value (`docs/trust.md`).

use std::sync::Arc;

use bma_types::Code;
use bma_vault::managed::mask::{Display, open_display, peek_display};
use bma_vault::managed::{ManagedAddress, PointerState};

use crate::ManagedVault;
use crate::metrics::bump;
use crate::names::not_custody;

impl ManagedVault {
    /// Opens the display envelope of the active version of a secret.
    ///
    /// # Errors
    ///
    /// `X_SECRET_REFERENCE_INVALID` for an id of OAuth custody; `X_SECRET_REVOKED` when the
    /// pointer does not name this version and the data key the display envelope names;
    /// `X_SECRET_DECRYPT_FAILED` for another org's, secret's or version's display envelope;
    /// `X_SECRET_FORMAT_UNSUPPORTED` for bytes that are not one.
    pub fn display(&self, address: &ManagedAddress, display: &[u8]) -> Result<Display, Code> {
        not_custody(address.secret)?;
        let dk_id = peek_display(display)?;
        // Read on this call: a retired version shows nothing from the swap on.
        let seen = self.pointer_for_use(address.org, address.secret, true)?;
        let pointer = &seen.pointer;
        let active = pointer.state == PointerState::Active
            && pointer.version == address.version
            && pointer.dk_id == dk_id;
        if !active {
            bump(&self.metrics.revoked);
            return Err(Code::SecretRevoked);
        }
        let data_key = match seen.data_key {
            Some(key) => key,
            None => {
                let key = Arc::new(self.load_data_key(address, &dk_id)?);
                self.remember_data_key(address.org, address.secret, seen.generation, &key)?;
                key
            }
        };
        open_display(display, address, &data_key)
    }
}
