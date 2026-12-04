//! Activation and retirement (104/25 step 4, c and d). The pointer moves forward one version at
//! a time, by a compare-and-swap on its object's generation: one winner. From that write every
//! replica refuses the older envelope, because every replica reads the pointer before it opens.

use bma_keysvc::Precondition;
use bma_types::{Code, ItemId, OrgId};
use bma_vault::format::hex;
use bma_vault::managed::names::{active_object, data_key_object, data_key_prefix};
use bma_vault::managed::{
    DkId, ManagedAddress, Pointer, PointerState, open_envelope, peek_envelope, wrap_data_key,
};

use crate::metrics::bump;
use crate::names::{abandoned_object, not_custody, version_of};
use crate::store::Put;
use crate::{ManagedVault, dk_object};

/// How often a swap is tried again when the pointer's generation moved under it.
const SWAP_ATTEMPTS: usize = 4;

/// `POST /v1/vault/activate`.
#[derive(Clone, Copy, Debug)]
pub struct ActivateRequest<'a> {
    /// The org, secret and version to make active.
    pub address: ManagedAddress,
    /// The candidate data key the envelope was sealed under.
    pub dk_id: DkId,
    /// The envelope the app stored as `pending`.
    pub envelope: &'a [u8],
    /// The active version the app replaces: `None` for a first activation. It must be
    /// `address.version - 1`: the pointer only ever moves forward by one.
    pub expected: Option<u64>,
}

/// The pointer as the app may see it (`GET /v1/vault/active`): ids and digests, never a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivePointer {
    /// The version the pointer names.
    pub version: u64,
    /// Its data key id, 32 lowercase hex characters.
    pub dk_id: String,
    /// SHA-256 of its envelope's authenticated data, 64 lowercase hex characters.
    pub aad_sha256: String,
    /// Active, or destroyed for good.
    pub state: PointerState,
}

impl From<&Pointer> for ActivePointer {
    fn from(pointer: &Pointer) -> Self {
        Self {
            version: pointer.version,
            dk_id: pointer.dk_id.to_hex(),
            aad_sha256: hex(&pointer.aad_sha256),
            state: pointer.state,
        }
    }
}

impl ManagedVault {
    /// The pointer of a secret, for the app's reconcile job. `None`: never activated (also when
    /// only the "nothing active yet" pointer of an abandoned first candidate is there).
    ///
    /// # Errors
    ///
    /// `X_SECRET_SOURCE_UNAVAILABLE` when the key store does not answer.
    pub fn active(&self, org: OrgId, secret: ItemId) -> Result<Option<ActivePointer>, Code> {
        Ok(self
            .read_pointer(org, secret)?
            .filter(|(pointer, _)| *pointer != Pointer::NOTHING)
            .map(|(pointer, _)| ActivePointer::from(&pointer)))
    }

    /// Makes a sealed candidate the active version (step 4c), then deletes the keys it retired
    /// (4d). Calling again with the same arguments answers the same and repeats the deletes, so
    /// a crash between the swap and the deletes is repaired by the retry, for as long as this
    /// version is the active one. Once a later version was activated, the retry answers
    /// `X_SECRET_VERSION_CONFLICT` like any other candidate of a passed version: this version
    /// did become active once, and the app learns which version is active now from
    /// [`Self::active`] (its reconcile job), not from this answer.
    ///
    /// # Errors
    ///
    /// `X_SECRET_VERSION_CONFLICT` only when the pointer says this candidate lost: the version
    /// is not the pointer's plus 1 (another candidate won, or a later version is active),
    /// `expected` is not the version before it, or the candidate has its tombstone (abandoned or
    /// swept). `X_SECRET_SOURCE_UNAVAILABLE` when the pointer's generation kept moving under the
    /// swap without any of those (an `abandon` or the sweep fencing other candidates of this
    /// secret): nobody won, call again. `X_SECRET_REVOKED` for a destroyed secret;
    /// `X_SECRET_DECRYPT_FAILED` when the envelope does not authenticate under that candidate
    /// key in the key store; `X_SECRET_EXPIRED` for a candidate sealed too long ago to activate
    /// (the sweep may be deleting it); `X_SECRET_REFERENCE_INVALID` for an id of OAuth custody.
    pub fn activate(&self, request: &ActivateRequest<'_>) -> Result<ActivePointer, Code> {
        not_custody(request.address.secret)?;
        self.activate_candidate(request)
    }

    /// [`Self::activate`] for any secret: the app's, through the check above, and a token set of
    /// OAuth custody, from `put_tokens`.
    pub(crate) fn activate_candidate(
        &self,
        request: &ActivateRequest<'_>,
    ) -> Result<ActivePointer, Code> {
        let address = &request.address;
        let header = peek_envelope(request.envelope)?;
        if header.aad.address != *address || header.dk_id != request.dk_id {
            return Err(Code::SecretDecryptFailed);
        }
        if request.expected != address.version.checked_sub(1).filter(|before| *before > 0) {
            return Err(Code::SecretVersionConflict);
        }
        let target = Pointer {
            version: address.version,
            dk_id: request.dk_id,
            aad_sha256: header.aad_sha256,
            state: PointerState::Active,
        };
        let name = active_object(address.org, address.secret);
        let abandoned = abandoned_object(address, &request.dk_id);
        // The order is the fence against `abandon` (abandon.rs): the pointer is read first, the
        // tombstone checked second, and the swap is conditional on the generation read.
        for _ in 0..SWAP_ATTEMPTS {
            let precondition = match self.read_pointer(address.org, address.secret)? {
                // Done before, by this call's first attempt or by its twin on another replica.
                Some((pointer, _)) if pointer == target => return self.retire(address, &target),
                Some((pointer, _)) if pointer.state == PointerState::Destroyed => {
                    return Err(Code::SecretRevoked);
                }
                Some((pointer, generation))
                    if pointer.version.checked_add(1) == Some(target.version) =>
                {
                    Precondition::Matches(generation)
                }
                None if target.version == 1 => Precondition::CreateOnly,
                _ => return Err(Code::SecretVersionConflict),
            };
            if self.store.get(&abandoned)?.is_some() {
                return Err(Code::SecretVersionConflict);
            }
            match self.authenticate_candidate(address, &request.dk_id, request.envelope) {
                // An `abandon` or the sweep on another replica wrote its tombstone and deleted
                // the key after the check above: the candidate lost, which the caller must read
                // as a loss.
                Err(Code::SecretDecryptFailed) if self.store.get(&abandoned)?.is_some() => {
                    return Err(Code::SecretVersionConflict);
                }
                // Another candidate won since the pointer was read, and its `retire` deleted
                // this one's key: the next turn reads the pointer again and answers the loss
                // (or, for the twin of this very call, the same success).
                Err(Code::SecretDecryptFailed) if self.reached(address, &target)? => continue,
                checked => checked?,
            }
            if let Put::Done(_) = self.store.put(&name, &target.to_bytes()?, precondition)? {
                bump(&self.metrics.activations);
                return self.retire(address, &target);
            }
            // Lost: another candidate won, or an `abandon` moved the generation. Read again.
        }
        // The generation moved every time and no read showed a loss: nobody won. Answering a
        // conflict here would make the caller throw away a candidate that can still activate.
        Err(Code::SecretSourceUnavailable)
    }

    /// Whether the pointer is at or past the target's version now.
    fn reached(&self, address: &ManagedAddress, target: &Pointer) -> Result<bool, Code> {
        Ok(self
            .read_pointer(address.org, address.secret)?
            .is_some_and(|(pointer, _)| pointer.version >= target.version))
    }

    /// The envelope must open under the candidate key the key store holds: only a sidecar writes
    /// there, so only an envelope a sidecar sealed can become active.
    fn authenticate_candidate(
        &self,
        address: &ManagedAddress,
        dk_id: &DkId,
        envelope: &[u8],
    ) -> Result<(), Code> {
        let name = data_key_object(address, dk_id)?;
        let object = self.store.get(&name)?.ok_or(Code::SecretDecryptFailed)?;
        // By the seal time the object carries, not the store's date: a re-wrap (an org key
        // rotation) is a new write and would make an old candidate young again.
        let stored = dk_object::decode(&object.bytes)?;
        let too_old = stored
            .sealed_at
            .saturating_add(self.limits.activate_window_secs);
        if self.now() >= too_old {
            return Err(Code::SecretExpired);
        }
        let keys = self.fresh_org_keys(address.org, false)?;
        let (data_key, under_previous) = keys.unwrap(address, stored.wrapped)?;
        drop(open_envelope(envelope, address, &data_key)?);
        if under_previous {
            // Sealed just before an org key rotation started: wrapped again under the current
            // key before the pointer names it, so the rotation's end cannot strand it. Losing
            // the swap means the rotation re-wrapped it first.
            let wrapped =
                self.random(|random| wrap_data_key(&keys.current, address, &data_key, random))?;
            let again = dk_object::encode(stored.sealed_at, &wrapped);
            self.store
                .put(&name, &again, Precondition::Matches(object.generation))?;
        }
        Ok(())
    }

    /// Step 4d: every key object of this secret at or below the active version goes, except the
    /// one the pointer names. Candidates of a later version are the sweep's.
    fn retire(&self, address: &ManagedAddress, target: &Pointer) -> Result<ActivePointer, Code> {
        let keep = data_key_object(address, &target.dk_id)?;
        self.store
            .delete_under(&data_key_prefix(address.org, address.secret), |name| {
                name == keep || version_of(name).is_none_or(|version| version > target.version)
            })?;
        self.evict(address.org, &[address.secret])?;
        Ok(ActivePointer::from(target))
    }
}
