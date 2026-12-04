//! Sealing (104/25 step 1 and step 4a): an entry from a person's browser, or a plaintext the
//! sidecar built itself (a regate, a token set), becomes an envelope under a new data key whose
//! wrapped object is written as a candidate. A candidate opens nothing until `activate` makes the
//! pointer name it.

use bma_keysvc::{Generation, Precondition};
use bma_resolve::convert;
use bma_types::Code;
use bma_vault::SecretValue;
use bma_vault::managed::names::{consumed_object, data_key_object};
use bma_vault::managed::{
    DataKey, DkId, EntryInfo, ManagedAddress, ManagedContent, ManagedPlain, PointerState,
    open_entry, peek_envelope, seal_envelope, wrap_data_key,
};

use crate::gate_classes::{Refused, check_classes};
use crate::metrics::bump;
use crate::names::not_custody;
use crate::orgkey_object::OrgKeys;
use crate::store::{Put, root_version_of};
use crate::{ManagedVault, dk_object};

/// How often a candidate is wrapped again when the org key keeps moving under the seal.
const FOLLOW_ATTEMPTS: usize = 3;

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
    /// `X_SECRET_REFERENCE_INVALID` for an id of OAuth custody ([`crate::names::is_custody_id`]);
    /// `X_SECRET_ENTRY_KEY_STALE` for an entry key this sidecar does not hold;
    /// `X_SECRET_DECRYPT_FAILED` when the entry does not open for this org, secret, version and
    /// key id; `X_SECRET_EXPIRED` for an entry typed too long ago; `X_SECRET_VALUE_INVALID`
    /// with a cause for a signed gate class that could never match this secret
    /// ([`crate::UNREACHABLE_CLASS`]); `X_BROKER_REQUEST_REPLAYED` for an entry sealed before;
    /// and as [`Self::seal_internal`].
    pub fn seal(&self, request: &SealRequest<'_>) -> Result<Sealed, Refused> {
        not_custody(request.address.secret)?;
        let key = self.entry_key(request.key_id)?;
        let info = EntryInfo {
            address: request.address,
            key_id: request.key_id.to_owned(),
        };
        let plain = open_entry(&key.pair, &info, request.entry)?;
        let now = self.now();
        let limits = &self.limits;
        if limits.entry_expired(plain.entered_at, now)
            || plain.entered_at > now.saturating_add(limits.entry_future_skew_secs)
        {
            return Err(Code::SecretExpired.into());
        }
        check_classes(&plain)?;
        let marker = consumed_object(request.address.org, &plain.entry_nonce)?;
        // The candidate is written first and the nonce consumed second, so a key service failure
        // in between never spends a person's entry for nothing. The marker names the candidate
        // it was written for: `<entered_at>.<dk id>`.
        let sealed = self.seal_internal(&request.address, &plain)?;
        let content = format!("{}.{}", plain.entered_at, sealed.dk_id.to_hex());
        let consumed = self
            .store
            .put(&marker, content.as_bytes(), Precondition::CreateOnly);
        if matches!(consumed, Ok(Put::Done(_))) {
            return Ok(sealed);
        }
        // The write may have landed with its answer lost (a timeout after the commit): the
        // marker then names this call's candidate, and the entry was spent on this envelope.
        let ours = self
            .store
            .get(&marker)
            .is_ok_and(|read| read.is_some_and(|marker| marker.bytes == content.as_bytes()));
        match consumed {
            _ if ours => Ok(sealed),
            // A replay: the marker names another candidate. This one's envelope is never
            // returned, so its key goes now (and with the sweep, if this delete fails).
            Ok(_) => {
                let _ = self
                    .store
                    .delete(&data_key_object(&request.address, &sealed.dk_id)?);
                Err(Code::BrokerRequestReplayed.into())
            }
            // Unknown whether the marker was written, and it cannot be read: the candidate is
            // left for the sweep, since nobody holds its envelope. The entry may be spent.
            Err(code) => Err(code.into()),
        }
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
        let (dk_id, data_key, wrapped, envelope) = self.random(|random| {
            let data_key = DataKey::generate(random)?;
            let dk_id = DkId::generate(random)?;
            let envelope = seal_envelope(plain, address, &data_key, root_version, &dk_id, random)?;
            let wrapped = wrap_data_key(&keys.current, address, &data_key, random)?;
            Ok((dk_id, data_key, wrapped, envelope))
        })?;
        let aad_sha256 = peek_envelope(&envelope)?.aad_sha256;
        let name = data_key_object(address, &dk_id)?;
        // The candidate's age counts from here, whatever re-wraps it later (`dk_object.rs`).
        let sealed_at = self.now();
        let stored = dk_object::encode(sealed_at, &wrapped);
        match self.store.put(&name, &stored, Precondition::CreateOnly)? {
            Put::Done(written) => {
                let candidate = (name.as_str(), &data_key, sealed_at);
                self.follow_rotation(address, candidate, &keys, written)?;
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

    /// An org key rotation on another replica may have started after this seal checked the org
    /// key and listed the org's data keys before the candidate was written: its last step would
    /// then drop the only key the candidate opens under. So the org key is checked again after
    /// the candidate write, and while it moved, the candidate is wrapped again under the key of
    /// the moment. A rotation that starts after this check lists the candidate and carries it.
    fn follow_rotation(
        &self,
        address: &ManagedAddress,
        (name, data_key, sealed_at): (&str, &DataKey, u64),
        sealed_under: &OrgKeys,
        mut written: Generation,
    ) -> Result<(), Code> {
        let Some(mut keys) = self.newer_org_keys(address.org, sealed_under)? else {
            return Ok(());
        };
        for _ in 0..FOLLOW_ATTEMPTS {
            let wrapped =
                self.random(|random| wrap_data_key(&keys.current, address, data_key, random))?;
            let stored = dk_object::encode(sealed_at, &wrapped);
            match self
                .store
                .put(name, &stored, Precondition::Matches(written))?
            {
                Put::Done(generation) => written = generation,
                // The rotation's own pass wrapped it first.
                Put::Conflict => return Ok(()),
            }
            match self.newer_org_keys(address.org, &keys)? {
                Some(newer) => keys = newer,
                None => return Ok(()),
            }
        }
        Ok(())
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
