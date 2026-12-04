//! Changing the signed gates of a secret (104/25 steps 14 and 16, `POST /v1/vault/regate`). The
//! gates are authenticated data of the envelope, so a change is a new envelope under a new data
//! key, one version up, and it takes effect only through `activate`. From that swap the older
//! envelope, with its weaker or stronger set, opens nowhere.
//!
//! Who may change them:
//!
//! - The old set is not null: only a `GateChange` statement signed by a key in the OLD set. The
//!   signer is named as in an approval proof (`bma-approval`): the key arrives as SPKI DER, its
//!   id is the SHA-256 of those bytes, and the signature is DER ECDSA P-256 over the statement's
//!   canonical bytes. Emptying or shrinking the set is a change like any other: it needs that
//!   signature.
//! - The old set is null: no signature. The first turn-on needs only the value, which is here.

use bma_approval::sig::{key_id, verify_p256};
use bma_types::Code;
use bma_vault::managed::{GateChange, ManagedAddress};

use crate::ManagedVault;
use crate::gate_classes::{Refused, check_classes};
use crate::seal::Sealed;

/// The approver's signature on a gate change statement.
#[derive(Clone, Copy, Debug)]
pub struct GateSignature<'a> {
    /// The signer's P-256 public key, SPKI DER. Accepted only if its SHA-256 is in the old set.
    pub signer_spki: &'a [u8],
    /// DER ECDSA P-256 over the statement bytes.
    pub signature: &'a [u8],
}

/// `POST /v1/vault/regate`.
#[derive(Clone, Copy, Debug)]
pub struct RegateRequest<'a> {
    /// The org, the secret and its CURRENT version.
    pub address: ManagedAddress,
    /// The active envelope.
    pub envelope: &'a [u8],
    /// The canonical bytes of the `GateChange` statement: this org, secret and version, the new
    /// set, a nonce.
    pub statement: &'a [u8],
    /// The signature, required when the old set is not null.
    pub signature: Option<GateSignature<'a>>,
}

impl ManagedVault {
    /// Seals the secret again with the statement's gates, as a candidate of the next version.
    /// The caller activates it with `address.version + 1`.
    ///
    /// # Errors
    ///
    /// `X_SECRET_REVOKED` when the envelope is not the active version;
    /// `X_HELPER_GATE_SIGNATURE` for a statement that does not parse, names another org, secret
    /// or version, or (old set not null) is not signed by a key of the old set;
    /// `X_SECRET_VALUE_INVALID` for a new set on a secret with the extension switch on (a value
    /// that may be released has no gate the app cannot lower), or, with a cause, for a class
    /// that could never match this secret ([`crate::UNREACHABLE_CLASS`]); and as
    /// [`Self::seal_internal`].
    pub fn regate(&self, request: &RegateRequest<'_>) -> Result<Sealed, Refused> {
        let refused: Refused = Code::HelperGateSignature.into();
        let address = &request.address;
        let change = GateChange::from_bytes(request.statement).map_err(|_| refused)?;
        if change.address != *address {
            return Err(refused);
        }
        // The pointer is read on this call whatever the envelope says: only the active
        // envelope's set decides who may sign.
        let mut plain = self.open_plain(address, request.envelope, true)?;
        if let Some(old) = &plain.signed_gates {
            let signed = request.signature.is_some_and(|by| {
                old.approver_keys_sha256().contains(&key_id(by.signer_spki))
                    && verify_p256(by.signer_spki, request.statement, by.signature)
            });
            if !signed {
                return Err(refused);
            }
        }
        plain.signed_gates = change.signed_gates;
        check_classes(&plain)?;
        let next = ManagedAddress {
            version: address
                .version
                .checked_add(1)
                .ok_or(Code::SecretVersionConflict)?,
            ..*address
        };
        Ok(self.seal_internal(&next, &plain)?)
    }
}
