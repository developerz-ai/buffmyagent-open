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
//!
//! A statement applies once and for a limited time. It carries `exp` and a nonce: past `exp` it
//! is refused, and the nonce is spent in the store every replica shares (`gatechanges/<org>/…`,
//! kept until `exp`) right after the candidate is written, as `seal` spends an entry. So a
//! statement a person signed whose candidate the app never activated cannot be posted again
//! later, while the secret still sits at the version it names, to get a fresh candidate of the
//! weaker set. What a withheld activation still has is the candidate of the first post, for the
//! 8 minutes any candidate has from its seal.

use bma_approval::sig::{key_id, verify_p256};
use bma_types::Code;
use bma_vault::managed::names::data_key_object;
use bma_vault::managed::{GateChange, ManagedAddress, SignedGates};

use crate::ManagedVault;
use crate::gate_classes::{Refused, check_classes};
use crate::limits::Limits;
use crate::names::{OnceKind, not_custody};
use crate::seal::Sealed;

/// The approver's signature on a gate change or carry statement.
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
    /// set, a nonce and an expiry.
    pub statement: &'a [u8],
    /// The signature, required when the old set is not null.
    pub signature: Option<GateSignature<'a>>,
}

/// Whether a key of `gates` signed `statement`.
pub(crate) fn signed_by(
    gates: &SignedGates,
    statement: &[u8],
    signature: Option<GateSignature<'_>>,
) -> bool {
    signature.is_some_and(|by| {
        gates
            .approver_keys_sha256()
            .contains(&key_id(by.signer_spki))
            && verify_p256(by.signer_spki, statement, by.signature)
    })
}

impl ManagedVault {
    /// Seals the secret again with the statement's gates, as a candidate of the next version.
    /// The caller activates it with `address.version + 1`.
    ///
    /// # Errors
    ///
    /// `X_SECRET_REVOKED` when the envelope is not the active version;
    /// `X_HELPER_GATE_SIGNATURE` for a statement that does not parse, names another org, secret
    /// or version, expires further away than a nonce may live (`once_max_ttl_secs`), or (old set
    /// not null) is not signed by a key of the old set; `X_SECRET_EXPIRED` for a statement past
    /// its `exp`; `X_BROKER_REQUEST_REPLAYED` for a statement applied before, on any replica;
    /// `X_SECRET_REFERENCE_INVALID` for an id of OAuth custody;
    /// `X_SECRET_VALUE_INVALID` for a new set on a secret with the extension switch on (a value
    /// that may be released has no gate the app cannot lower), or, with a cause, for a class
    /// that could never match this secret ([`crate::UNREACHABLE_CLASS`]); and as
    /// [`Self::seal_internal`].
    pub fn regate(&self, request: &RegateRequest<'_>) -> Result<Sealed, Refused> {
        let refused: Refused = Code::HelperGateSignature.into();
        let address = &request.address;
        not_custody(address.secret)?;
        let change = GateChange::from_bytes(request.statement).map_err(|_| refused)?;
        if change.address != *address {
            return Err(refused);
        }
        let now = self.now();
        if Limits::nonce_expired(change.exp, now) {
            return Err(Code::SecretExpired.into());
        }
        if change.exp > now.saturating_add(self.limits.once_max_ttl_secs) {
            return Err(refused);
        }
        // The pointer is read on this call whatever the envelope says: only the active
        // envelope's set decides who may sign.
        let mut plain = self.open_plain(address, request.envelope, true)?;
        if let Some(old) = &plain.signed_gates
            && !signed_by(old, request.statement, request.signature)
        {
            return Err(refused);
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
        let sealed = self.seal_internal(&next, &plain)?;
        // The candidate first, the nonce second, as `seal` does: a key service failure in
        // between spends nothing. A statement applied before loses here, on any replica, and
        // its new candidate, whose envelope is never returned, goes now (or with the sweep).
        let spent = self.consume_once(address.org, OnceKind::GateChange, &change.nonce, change.exp);
        if let Err(code) = spent {
            let _ = self.store.delete(&data_key_object(&next, &sealed.dk_id)?);
            return Err(code.into());
        }
        Ok(sealed)
    }
}
