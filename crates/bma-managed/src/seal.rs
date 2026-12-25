//! Sealing (104/25 step 1 and step 4a): an entry from a person's browser, or a plaintext the
//! sidecar built itself (a regate, a token set), becomes an envelope under a new data key whose
//! wrapped object is written as a candidate. A candidate opens nothing until `activate` makes the
//! pointer name it.

use bma_keysvc::{Generation, Precondition};
use bma_resolve::convert;
use bma_types::Code;
use bma_vault::SecretValue;
use bma_vault::managed::mask::seal_display;
use bma_vault::managed::names::data_key_object;
use bma_vault::managed::{
    DataKey, DkId, EntryInfo, EntryLink, ManagedAddress, ManagedContent, ManagedPlain,
    PointerState, open_linked_entry, peek_envelope, seal_envelope, wrap_data_key,
};

use crate::form_rules::{check_rules, check_sealing};
use crate::gate_classes::{Refused, check_classes};
use crate::metrics::bump;
use crate::names::not_custody;
use crate::orgkey_object::OrgKeys;
use crate::seal_form::CarryOnto;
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

/// What a seal may add to a [`SealRequest`]: the setup page it came from (slice 27), its person.
#[derive(Clone, Copy, Debug, Default)]
pub struct SealForm<'a> {
    /// The setup link the app says the entry came from, with its request, or `None`. The
    /// entry's `info` binds both, a sealed form states the request again inside, and one entry
    /// seals per link (point 11).
    pub link: Option<&'a EntryLink>,
    /// The person the app says posts the entry, a lowercase UUID, or `None`: not compared.
    pub entered_by: Option<&'a str>,
    /// Step 18: the entry adds one sealed field to the version before. `None`: the entry is the
    /// whole secret.
    pub carry: Option<CarryOnto<'a>>,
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
    /// The display envelope of a sealed form (the last 4 characters of its `token` fields,
    /// `bma_vault::managed::mask`), under the same data key. `None` for a single value.
    pub display: Option<Vec<u8>>,
}

impl ManagedVault {
    /// Seals an entry (step 1). The entry is consumed: it seals once, on any replica.
    ///
    /// # Errors
    ///
    /// `X_SECRET_REFERENCE_INVALID` for an id of OAuth custody ([`crate::names::is_custody_id`]);
    /// `X_SECRET_ENTRY_KEY_STALE` for an entry key this sidecar does not hold;
    /// `X_SECRET_DECRYPT_FAILED` when the entry does not open for this org, secret, version,
    /// key id, request and link; `X_SECRET_EXPIRED` for an entry typed too long ago;
    /// `X_SECRET_VALUE_INVALID` with a cause for a signed gate class that could never match
    /// this secret ([`crate::UNREACHABLE_CLASS`]) or for inject rules no call could use
    /// ([`crate::UNUSABLE_RULES`]); `X_SECRET_BINDING_MISMATCH` for a sealed form that names
    /// another request than its entry, or a carried entry that changes a host, a rule or a gate;
    /// `X_HELPER_GATE_SIGNATURE` for a carry under signed gates that no listed key signed;
    /// `X_BROKER_REQUEST_REPLAYED` for an entry sealed before, or a second entry of one setup
    /// link; and as [`Self::seal_internal`].
    pub fn seal(&self, request: &SealRequest<'_>) -> Result<Sealed, Refused> {
        self.seal_from(request, &SealForm::default())
    }

    /// [`Self::seal`] of an entry that came from a setup link, or that adds one field to the
    /// active version (`form.carry`).
    ///
    /// # Errors
    ///
    /// As [`Self::seal`].
    pub fn seal_from(
        &self,
        request: &SealRequest<'_>,
        form: &SealForm<'_>,
    ) -> Result<Sealed, Refused> {
        not_custody(request.address.secret)?;
        let key = self.entry_key(request.key_id)?;
        let info = EntryInfo {
            address: request.address,
            key_id: request.key_id.to_owned(),
        };
        let entry = open_linked_entry(&key.pair, (&info, form.link), request.entry)?;
        let now = self.now();
        let limits = &self.limits;
        if limits.entry_expired(entry.entered_at, now)
            || entry.entered_at > now.saturating_add(limits.entry_future_skew_secs)
        {
            return Err(Code::SecretExpired.into());
        }
        // A sealed form names the setup request its page showed: the entry's own (a single value
        // names none, and so does an entry without a link).
        if entry.request() != form.link.and_then(|from| from.request.as_deref()) {
            return Err(Code::SecretBindingMismatch.into());
        }
        // Compare the entry's person.
        if form
            .entered_by
            .is_some_and(|person| person != entry.entered_by)
        {
            return Err(Code::SecretBindingMismatch.into());
        }
        check_sealing(&entry)?;
        let plain = match form.carry {
            Some(onto) => self.carried(request, &onto, entry)?,
            None => entry,
        };
        check_classes(&plain)?;
        check_rules(&plain, now)?;
        // The candidate is written first and the entry spent second, so a key service that fails
        // before the entry's nonce is spent costs the person nothing: the same call again seals.
        let sealed = self.seal_internal(&request.address, &plain)?;
        let entered = (plain.entered_at, plain.entry_nonce.as_str());
        let markers = Self::entry_markers(request.address.org, form.link, entered, &sealed.dk_id)?;
        for (marker, content) in &markers {
            if let Err(code) = self.spend(marker, content) {
                // A replay: this candidate's envelope is never returned, so its key goes now (and
                // with the sweep, if this delete fails).
                if code == Code::BrokerRequestReplayed {
                    let _ = self
                        .store
                        .delete(&data_key_object(&request.address, &sealed.dk_id)?);
                }
                return Err(code.into());
            }
        }
        Ok(sealed)
    }

    /// Creates `marker` with `content`, once.
    ///
    /// `X_BROKER_REQUEST_REPLAYED` when it exists with another content. When it is unknown
    /// whether the marker was written and it cannot be read, the key service's code: the
    /// candidate is then left for the sweep, since nobody holds its envelope. If that was the
    /// nonce's marker and the write had landed, the entry is spent: the person types it again.
    fn spend(&self, marker: &str, content: &str) -> Result<(), Code> {
        let created = self
            .store
            .put(marker, content.as_bytes(), Precondition::CreateOnly);
        if matches!(created, Ok(Put::Done(_))) {
            return Ok(());
        }
        // The write may have landed with its answer lost (a timeout after the commit), or it is
        // an earlier try of this entry: the marker then says what this call would write.
        let ours = self
            .store
            .get(marker)
            .is_ok_and(|read| read.is_some_and(|marker| marker.bytes == content.as_bytes()));
        match created {
            _ if ours => Ok(()),
            Ok(_) => Err(Code::BrokerRequestReplayed),
            Err(code) => Err(code),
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
        let form = match &plain.content {
            ManagedContent::Value(value) if value.expose().len() < SecretValue::MIN_LEN => {
                return Err(Code::SecretValueInvalid);
            }
            ManagedContent::Value(_) => false,
            ManagedContent::Fields(_) => true,
        };
        self.check_next_version(address)?;
        let keys = self.fresh_org_keys(address.org, true)?;
        let root_version = root_version_of(&keys.object.current)?.0;
        let (dk_id, data_key, wrapped, envelope, display) = self.random(|random| {
            let data_key = DataKey::generate(random)?;
            let dk_id = DkId::generate(random)?;
            let envelope = seal_envelope(plain, address, &data_key, root_version, &dk_id, random)?;
            let wrapped = wrap_data_key(&keys.current, address, &data_key, random)?;
            let display = form
                .then(|| seal_display(plain, address, &data_key, &dk_id, random))
                .transpose()?;
            Ok((dk_id, data_key, wrapped, envelope, display))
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
                    display,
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
