//! Sealing (104/25 step 1 and step 4a): an entry from a person's browser, or a plaintext the
//! sidecar built itself (a regate, a token set), becomes an envelope under a new data key whose
//! wrapped object is written as a candidate. A candidate opens nothing until `activate` makes the
//! pointer name it.

use bma_keysvc::Precondition;
use bma_resolve::convert;
use bma_types::Code;
use bma_vault::SecretValue;
use bma_vault::managed::names::{consumed_object, data_key_object};
use bma_vault::managed::{
    DataKey, DkId, EntryInfo, ManagedAddress, ManagedContent, ManagedPlain, PointerState,
    open_entry, peek_envelope, seal_envelope, wrap_data_key,
};

use crate::ManagedVault;
use crate::metrics::bump;
use crate::store::{Put, root_version_of};

/// `POST /v1/vault/seal`: what the app forwards from the browser.
#[derive(Clone, Copy, Debug)]
pub struct SealRequest<'a> {
    /// The org, secret and version the app says the entry is for. The entry's HPKE `info` binds
    /// them: other values do not open it.
    pub address: ManagedAddress,
    /// The entry key the browser sealed to.
    pub key_id: &'a str,
    /// The entry ciphertext.
    pub entry: &'a [u8],
}

/// A sealed candidate: what the app stores and later activates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    /// The envelope. Ciphertext.
    pub envelope: Vec<u8>,
    /// The candidate data key it was sealed under.
    pub dk_id: DkId,
    /// SHA-256 of the envelope's authenticated data: what the pointer will record.
    pub aad_sha256: [u8; 32],
}

impl ManagedVault {
    /// Seals an entry (step 1). The entry is consumed: it seals once, on any replica.
    ///
    /// # Errors
    ///
    /// `X_SECRET_ENTRY_KEY_STALE` for an entry key this sidecar does not hold;
    /// `X_SECRET_DECRYPT_FAILED` when the entry does not open for this org, secret, version and
    /// key id; `X_SECRET_EXPIRED` for an entry typed too long ago; `X_BROKER_REQUEST_REPLAYED`
    /// for an entry sealed before; and as [`Self::seal_internal`].
    pub fn seal(&self, request: &SealRequest<'_>) -> Result<Sealed, Code> {
        let key = self.entry_key(request.key_id)?;
        let info = EntryInfo {
            address: request.address,
            key_id: request.key_id.to_owned(),
        };
        let plain = open_entry(&key.pair, &info, request.entry)?;
        let now = self.now();
        let limits = &self.limits;
        if now > plain.entered_at.saturating_add(limits.entry_max_age_secs)
            || plain.entered_at > now.saturating_add(limits.entry_future_skew_secs)
        {
            return Err(Code::SecretExpired);
        }
        let marker = consumed_object(request.address.org, &plain.entry_nonce)?;
        // The candidate is written first and the nonce consumed second, so a key service failure
        // in between never spends a person's entry for nothing. A replay loses the create-only
        // write below, and its candidate, whose envelope is never returned, is deleted.
        let sealed = self.seal_internal(&request.address, &plain)?;
        let consumed = self.store.put(
            &marker,
            plain.entered_at.to_string().as_bytes(),
            Precondition::CreateOnly,
        );
        if matches!(consumed, Ok(Put::Done(_))) {
            return Ok(sealed);
        }
        // Left behind on a failure, it is swept: nobody holds its envelope.
        let _ = self
            .store
            .delete(&data_key_object(&request.address, &sealed.dk_id)?);
        consumed.and(Err(Code::BrokerRequestReplayed))
    }

    /// Seals a plaintext the sidecar holds as a candidate of `address.version`: the next version
    /// of a regate, a token set of `oauth.exchange` or `oauth.refresh`. It takes effect only
    /// through [`Self::activate`].
    ///
    /// # Errors
    ///
    /// The broker's refusal of the binding or the injection (slice 03 rules);
    /// `X_SECRET_VALUE_INVALID` for a value under 4 bytes or a field outside its rule;
    /// `X_SECRET_REVOKED` for a destroyed secret; `X_SECRET_VERSION_CONFLICT` when the version is
    /// not the active one plus 1; `X_HELPER_BUSY` and `X_SECRET_SOURCE_UNAVAILABLE` from the key
    /// service.
    pub fn seal_internal(
        &self,
        address: &ManagedAddress,
        plain: &ManagedPlain,
    ) -> Result<Sealed, Code> {
        convert::binding(&plain.binding)?;
        convert::injection(&plain.inject)?;
        let ManagedContent::Value(value) = &plain.content;
        if value.expose().len() < SecretValue::MIN_LEN {
            return Err(Code::SecretValueInvalid);
        }
        self.check_next_version(address)?;
        let keys = self.fresh_org_keys(address.org, true)?;
        let root_version = root_version_of(&keys.object.current)?.0;
        let (dk_id, wrapped, envelope) = self.random(|random| {
            let data_key = DataKey::generate(random)?;
            let dk_id = DkId::generate(random)?;
            let envelope = seal_envelope(plain, address, &data_key, root_version, &dk_id, random)?;
            let wrapped = wrap_data_key(&keys.current, address, &data_key, random)?;
            Ok((dk_id, wrapped, envelope))
        })?;
        let aad_sha256 = peek_envelope(&envelope)?.aad_sha256;
        match self.store.put(
            &data_key_object(address, &dk_id)?,
            &wrapped,
            Precondition::CreateOnly,
        )? {
            Put::Done(_) => {
                bump(&self.metrics.seals);
                Ok(Sealed {
                    envelope,
                    dk_id,
                    aad_sha256,
                })
            }
            // 16 random bytes named an existing object: not this seal's key, so no envelope.
            Put::Conflict => Err(Code::SecretSourceUnavailable),
        }
    }

    /// Refuses early what `activate` would refuse later, before a candidate is written or an
    /// entry consumed.
    fn check_next_version(&self, address: &ManagedAddress) -> Result<(), Code> {
        let next = match self.read_pointer(address.org, address.secret)? {
            None => Some(1),
            Some((pointer, _)) if pointer.state == PointerState::Destroyed => {
                return Err(Code::SecretRevoked);
            }
            Some((pointer, _)) => pointer.version.checked_add(1),
        };
        (next == Some(address.version))
            .then_some(())
            .ok_or(Code::SecretVersionConflict)
    }
}
