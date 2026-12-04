//! OAuth custody (104/25 step 7): a token set is sealed inside the sidecar as an envelope, like
//! any managed secret, and the app gets a reference. This is the store behind the executor's
//! `TokenVault` (`bma-exec`, `oauth/custody.rs`): `current`, `put(expected)`, `forget`.
//!
//! The app does not hold these envelopes, and the key store is the only store every replica
//! reads, so the envelope of each version rests there as `oauth/<org>/<secret>/<version>/<dk id>`.
//! It is ciphertext; the key that opens it stays in `dk/…`, wrapped by the org key.
//!
//! A put is seal, store, activate. The pointer's compare-and-swap picks one winner when two
//! replicas refresh at once; the loser's key object and envelope are deleted, so no envelope is
//! left paired with another key.
//!
//! A forgotten token set is destroyed, and a destroyed secret never activates again: a new
//! authorization of the same connection needs a new secret id.

use bma_types::{Code, ItemId, OrgId};
use bma_vault::managed::names::data_key_object;
use bma_vault::managed::plain::new_entry_nonce;
use bma_vault::managed::{ManagedAddress, ManagedContent, ManagedPlain, Pointer, PointerState};
use bma_vault::{Injection, ItemBinding, SecretValue};
use zeroize::Zeroizing;

use crate::ManagedVault;
use crate::activate::ActivateRequest;
use crate::names::{token_envelope_object, token_envelope_prefix, version_of};
use crate::store::Put;

/// Which token set: the org and the managed secret that holds it. The secret id is always in
/// the custody id space ([`crate::names::is_custody_id`]), which the vault's routes refuse: the
/// app can compute a slot's id, and may not seal, activate, abandon or destroy over it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TokenSlot {
    org: OrgId,
    secret: ItemId,
}

impl TokenSlot {
    /// The slot of `org` whose id is `digest` with the UUID version (8) and variant bits set: the
    /// caller hashes what names the token set (the sidecar's `custody.rs`).
    #[must_use]
    pub fn from_digest(org: OrgId, mut digest: [u8; 16]) -> Self {
        digest[6] = (digest[6] & 0x0f) | 0x80;
        digest[8] = (digest[8] & 0x3f) | 0x80;
        Self {
            org,
            secret: ItemId::from_u128(u128::from_be_bytes(digest)),
        }
    }

    /// The org.
    #[must_use]
    pub fn org(&self) -> OrgId {
        self.org
    }

    /// The managed secret that holds the token set.
    #[must_use]
    pub fn secret(&self) -> ItemId {
        self.secret
    }
}

/// A token set to seal. Holds secrets: zeroized on drop, no `Debug`, no `Clone`.
pub struct TokenSeal {
    /// The sealed value (the executor's `TokenSet::sealed_value`).
    pub value: Zeroizing<Vec<u8>>,
    /// Where the tokens may go: the resource and the token endpoint.
    pub binding: ItemBinding,
    /// How the access token is attached.
    pub inject: Injection,
    /// The connection's tags.
    pub tags: Vec<String>,
    /// The person who authorized the connection, a lowercase UUID.
    pub entered_by: String,
}

/// The active token set, for the refresh and the injector, in this process only. Zeroized on
/// drop, no `Debug`.
pub struct CurrentTokens {
    /// Its version, from 1.
    pub version: u64,
    /// The sealed value, opened.
    pub value: Zeroizing<Vec<u8>>,
}

impl ManagedVault {
    /// Stores `seal` as the next version when the active one is `expected` (`None`: there is
    /// none). Answers the new version.
    ///
    /// # Errors
    ///
    /// `X_SECRET_VERSION_CONFLICT` when another writer got there first: its set is the current
    /// one, and nothing of this call is left behind. `X_SECRET_REVOKED` for a forgotten slot.
    /// And as [`Self::seal_internal`].
    pub fn put_tokens(
        &self,
        slot: TokenSlot,
        expected: Option<u64>,
        seal: TokenSeal,
    ) -> Result<u64, Code> {
        let version = expected
            .map_or(Some(1), |active| active.checked_add(1))
            .ok_or(Code::SecretVersionConflict)?;
        let address = ManagedAddress {
            org: slot.org,
            secret: slot.secret,
            version,
        };
        let plain = ManagedPlain {
            content: ManagedContent::Value(SecretValue::new(seal.value)?),
            binding: seal.binding,
            inject: seal.inject,
            tags: seal.tags,
            signed_gates: None,
            extension_keys_sha256: Vec::new(),
            entry_nonce: self.random(new_entry_nonce)?,
            entered_by: seal.entered_by,
            entered_at: self.now(),
        };
        let sealed = self.seal_internal(&address, &plain)?;
        drop(plain);
        let object = token_envelope_object(&address, &sealed.dk_id);
        // The envelope is stored before the pointer names it: a crash in between leaves an
        // orphan for the sweep, never an active version whose envelope is nowhere.
        let activated = self
            .store
            .put(
                &object,
                &sealed.envelope,
                bma_keysvc::Precondition::CreateOnly,
            )
            .and_then(|stored| match stored {
                Put::Done(_) => self.activate_candidate(&ActivateRequest {
                    address,
                    dk_id: sealed.dk_id,
                    envelope: &sealed.envelope,
                    expected,
                }),
                Put::Conflict => Err(Code::SecretSourceUnavailable),
            });
        match activated {
            Ok(_) => {
                self.store
                    .delete_under(&token_envelope_prefix(slot.org, slot.secret), |name| {
                        name == object || version_of(name).is_none_or(|other| other > version)
                    })?;
                Ok(version)
            }
            Err(Code::SecretVersionConflict) => {
                // Lost for certain: the pointer names another candidate. This call's key and
                // envelope go now. After any other failure the swap may have landed, so nothing
                // is deleted here; the sweep deletes only what the pointer does not name.
                self.store
                    .delete(&data_key_object(&address, &sealed.dk_id)?)?;
                self.store.delete(&object)?;
                Err(Code::SecretVersionConflict)
            }
            Err(code) => Err(code),
        }
    }

    /// The active token set, or `None` when the slot has none (never stored, or forgotten).
    ///
    /// # Errors
    ///
    /// `X_SECRET_DECRYPT_FAILED` when the active envelope is not in the key store on two reads of
    /// the pointer, or does not open; `X_SECRET_REVOKED` when the pointer moved twice while this
    /// call read it.
    pub fn current_tokens(&self, slot: TokenSlot) -> Result<Option<CurrentTokens>, Code> {
        let mut last = Code::SecretRevoked;
        // The pointer may move between its read and the open: a refresh on another replica.
        for _ in 0..2 {
            let Some((pointer, _)) = self.read_pointer(slot.org, slot.secret)? else {
                return Ok(None);
            };
            if pointer.state == PointerState::Destroyed || pointer == Pointer::NOTHING {
                return Ok(None);
            }
            let address = ManagedAddress {
                org: slot.org,
                secret: slot.secret,
                version: pointer.version,
            };
            let Some(envelope) = self
                .store
                .get(&token_envelope_object(&address, &pointer.dk_id))?
            else {
                // Gone between the two reads: a refresh on another replica won and its cleanup
                // deleted this version's envelope. The next turn reads the pointer again.
                last = Code::SecretDecryptFailed;
                continue;
            };
            match self.open_plain(&address, &envelope.bytes, true) {
                Ok(plain) => {
                    // A token set is one value: the sidecar sealed it itself.
                    let ManagedContent::Value(value) = plain.content else {
                        return Err(Code::SecretFormatUnsupported);
                    };
                    return Ok(Some(CurrentTokens {
                        version: pointer.version,
                        value: value.into_bytes(),
                    }));
                }
                Err(Code::SecretRevoked) => last = Code::SecretRevoked,
                Err(code) => return Err(code),
            }
        }
        Err(last)
    }

    /// Destroys every version of a token set. Answers whether there was one.
    ///
    /// # Errors
    ///
    /// As [`Self::destroy`].
    pub fn forget_tokens(&self, slot: TokenSlot) -> Result<bool, Code> {
        self.destroy_any(slot.org, slot.secret, &|| true)
            .map(|(was_active, _)| was_active)
    }
}
