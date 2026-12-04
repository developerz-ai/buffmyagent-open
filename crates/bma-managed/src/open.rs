//! The use path (104/25 steps 2 and 5): an envelope opens only when the pointer names exactly it,
//! under the data key the key store holds at the path the pointer names. Nothing the request
//! carries beside the envelope is read: no wrap, no signer, no "current version".

use std::sync::Arc;

use bma_resolve::{ManagedKeys, Opened, SealedItem, VaultKind};
use bma_types::Code;
use bma_vault::managed::names::data_key_object;
use bma_vault::managed::{
    DataKey, DkId, ManagedAddress, ManagedPlain, PointerState, open_envelope, peek_envelope,
};

use crate::ManagedVault;
use crate::metrics::bump;

impl ManagedVault {
    /// Opens the active envelope of a secret. `always_fresh` reads the pointer conditionally
    /// whatever the envelope says; an envelope with signed gates is always read that way.
    pub(crate) fn open_plain(
        &self,
        address: &ManagedAddress,
        envelope: &[u8],
        always_fresh: bool,
    ) -> Result<ManagedPlain, Code> {
        let header = peek_envelope(envelope)?;
        // Another org's, secret's or version's envelope under this address: it never opens.
        if header.aad.address != *address {
            return Err(Code::SecretDecryptFailed);
        }
        let always = always_fresh || header.aad.signed_gates.is_some();
        let seen = self.pointer_for_use(address.org, address.secret, always)?;
        let pointer = &seen.pointer;
        let active = pointer.state == PointerState::Active
            && pointer.version == address.version
            && pointer.dk_id == header.dk_id
            && pointer.aad_sha256 == header.aad_sha256;
        if !active {
            bump(&self.metrics.revoked);
            return Err(Code::SecretRevoked);
        }
        let data_key = if let Some(key) = seen.data_key {
            bump(&self.metrics.data_key_cache_hits);
            key
        } else {
            let key = Arc::new(self.load_data_key(address, &pointer.dk_id)?);
            self.remember_data_key(address.org, address.secret, seen.generation, &key)?;
            key
        };
        let plain = open_envelope(envelope, address, &data_key)?;
        bump(&self.metrics.opens);
        Ok(plain)
    }

    /// The data key `dk/<org>/<secret>/<version>/<dk id>`, unwrapped under the org's key.
    ///
    /// `X_SECRET_DECRYPT_FAILED` when the object is gone or opens under no key of the org.
    pub(crate) fn load_data_key(
        &self,
        address: &ManagedAddress,
        dk_id: &DkId,
    ) -> Result<DataKey, Code> {
        let object = self
            .store
            .get(&data_key_object(address, dk_id)?)?
            .ok_or(Code::SecretDecryptFailed)?;
        let wrapped = crate::dk_object::decode(&object.bytes)?.wrapped;
        let keys = self.org_keys(address.org)?;
        match keys.unwrap(address, wrapped) {
            Ok((key, _)) => Ok(key),
            // A rotation on another replica may have moved the org key since it was cached here:
            // one re-read, only if the object's generation moved.
            Err(code) => match self.newer_org_keys(address.org, &keys)? {
                Some(newer) => newer.unwrap(address, wrapped).map(|(key, _)| key),
                None => Err(code),
            },
        }
    }
}

impl ManagedKeys for ManagedVault {
    fn open_managed(&self, item: &SealedItem) -> Result<Opened, Code> {
        if item.vault != VaultKind::Managed {
            return Err(Code::HelperRequired);
        }
        let address = ManagedAddress {
            org: item.address.org,
            secret: item.address.item,
            version: item.address.version,
        };
        self.open_plain(&address, &item.ciphertext, false)
            .map(opened)
    }
}

/// An opened plaintext as the resolver takes it.
pub(crate) fn opened(plain: ManagedPlain) -> Opened {
    Opened {
        signed_gates: plain.signed_gates.clone(),
        extension_keys_sha256: plain.extension_keys_sha256.clone(),
        plain: plain.into_item_plain(),
    }
}
