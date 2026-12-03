//! Recipient attestations. A recipient row says who may open an item; the cloud stores the rows,
//! so it could invent one. Each row therefore carries an ECDSA P-256 signature, by the signing
//! key of the user who added it, over the JCS of
//! `{"added_at":…,"ctx":"bma-vault/v1/recipient","item":…,"kind":…,"org":…,"recipient_key_sha256":…}`,
//! plus `"recipient_signing_sha256":…` for a user, whose signing key can attest in turn.
//!
//! A client re-wraps only to rows whose attestation chain ends in a signer it already trusts: its
//! own signing key, or one it attested and recorded itself. [`TrustedSigners`] is that record,
//! kept on the client, never read from the cloud. Every other row is skipped and reported.

use std::collections::HashSet;

use bma_types::{Code, ItemId, OrgId};
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{DerSignature, Signature, VerifyingKey};

use crate::format::{ContextValue, MAX_INTEGER, context, sha256_hex};
use crate::hpke::{PublicKeyBytes, check_public_key};
use crate::keys::UserVaultKey;

/// Who a recipient is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RecipientKind {
    /// A user's vault key. Its row also names the user's signing key.
    User,
    /// A helper's vault key (fingerprint shown from slice 105/04).
    Helper,
}

impl RecipientKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Helper => "helper",
        }
    }
}

/// A recipient row, as stored by the cloud.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recipient {
    /// User or helper.
    pub kind: RecipientKind,
    /// The HPKE public key the item key is wrapped to.
    pub public_key: PublicKeyBytes,
    /// A user's signing key; `None` for a helper.
    pub signing_key: Option<PublicKeyBytes>,
    /// When it was added, Unix seconds.
    pub added_at: u64,
    /// The signing public key of the user who added it.
    pub signer: PublicKeyBytes,
    /// DER ECDSA signature over the statement. Empty when the row was never attested.
    pub signature: Vec<u8>,
}

/// Why a row was skipped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Skipped {
    /// The row carries no signature.
    Unattested,
    /// The signer is not a key this client trusts, directly or through a chain.
    UnknownSigner,
    /// The signature does not verify over this row, item and org, or the row is malformed.
    BadSignature,
    /// This client revoked the row's key.
    Revoked,
}

/// The signing keys this client trusts (its own, and the ones it attested itself), and the keys
/// it revoked. Both are the client's own record, never read from the cloud.
///
/// A revocation must be remembered here: the server deletes a revoked helper's wraps, but the
/// row's old attestation stays a valid signature, and a cloud that serves it again would get the
/// next rotated value wrapped to the revoked key. A revoked key is never a recipient and never a
/// signer again. Carrying revocations to the person's other devices is slice 104/16's.
#[derive(Clone, Debug, Default)]
pub struct TrustedSigners {
    trusted: HashSet<PublicKeyBytes>,
    revoked: HashSet<PublicKeyBytes>,
}

impl TrustedSigners {
    /// Trusts no key yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Trusts `key`, unless it was revoked.
    pub fn trust(&mut self, key: PublicKeyBytes) {
        if !self.revoked.contains(&key) {
            self.trusted.insert(key);
        }
    }

    /// Revokes `key` for good: a helper's or user's HPKE key, or a signing key (a lost device,
    /// a rotated user vault key).
    pub fn revoke(&mut self, key: PublicKeyBytes) {
        self.trusted.remove(&key);
        self.revoked.insert(key);
    }

    /// True when `key` is trusted.
    #[must_use]
    pub fn contains(&self, key: &PublicKeyBytes) -> bool {
        self.trusted.contains(key)
    }

    /// True when `key` was revoked.
    #[must_use]
    pub fn is_revoked(&self, key: &PublicKeyBytes) -> bool {
        self.revoked.contains(key)
    }
}

/// The statement a recipient row's signature covers.
fn statement(org: OrgId, item: ItemId, row: &Recipient) -> Result<Vec<u8>, Code> {
    let shape = matches!(
        (row.kind, &row.signing_key),
        (RecipientKind::User, Some(_)) | (RecipientKind::Helper, None)
    );
    if !shape || row.added_at > MAX_INTEGER {
        return Err(Code::SecretValueInvalid);
    }
    let (org, item) = (org.to_string(), item.to_string());
    let fingerprint = sha256_hex(&row.public_key);
    let signing = row.signing_key.as_ref().map(|key| sha256_hex(key));
    let mut members = vec![
        ("added_at", ContextValue::Integer(row.added_at)),
        ("ctx", ContextValue::Text("bma-vault/v1/recipient")),
        ("item", ContextValue::Text(&item)),
        ("kind", ContextValue::Text(row.kind.as_str())),
        ("org", ContextValue::Text(&org)),
        ("recipient_key_sha256", ContextValue::Text(&fingerprint)),
    ];
    if let Some(signing) = &signing {
        members.push(("recipient_signing_sha256", ContextValue::Text(signing)));
    }
    context(&members)
}

/// Attests a recipient for an item, signed by `adder`'s vault key. A user recipient names its
/// signing key; a helper does not.
///
/// # Errors
///
/// `X_SECRET_VALUE_INVALID` when a key is not a P-256 point, a user has no signing key or a
/// helper has one, or `added_at` is past 2^53 - 1.
pub fn attest(
    adder: &UserVaultKey,
    org: OrgId,
    item: ItemId,
    kind: RecipientKind,
    recipient_key: &PublicKeyBytes,
    signing_key: Option<&PublicKeyBytes>,
    added_at: u64,
) -> Result<Recipient, Code> {
    check_public_key(recipient_key)?;
    signing_key.map(|key| check_public_key(key)).transpose()?;
    let mut row = Recipient {
        kind,
        public_key: *recipient_key,
        signing_key: signing_key.copied(),
        added_at,
        signer: adder.public().signing,
        signature: Vec::new(),
    };
    let signature: Signature = adder.signing_key().sign(&statement(org, item, &row)?);
    row.signature = DerSignature::from(signature).as_bytes().to_vec();
    Ok(row)
}

/// Checks one row: attested, by a trusted signer, over this item and org.
///
/// # Errors
///
/// The reason the row is skipped.
pub fn check_recipient(
    org: OrgId,
    item: ItemId,
    row: &Recipient,
    trusted: &TrustedSigners,
) -> Result<(), Skipped> {
    if trusted.is_revoked(&row.public_key)
        || row.signing_key.is_some_and(|key| trusted.is_revoked(&key))
    {
        return Err(Skipped::Revoked);
    }
    if row.signature.is_empty() {
        return Err(Skipped::Unattested);
    }
    if !trusted.contains(&row.signer) {
        return Err(Skipped::UnknownSigner);
    }
    verify_signature(
        &row.signer,
        &row.signature,
        &statement(org, item, row).map_err(|_| Skipped::BadSignature)?,
    )
    .map_err(|_| Skipped::BadSignature)
}

/// Verifies a DER ECDSA P-256 signature by `signer` over `message`.
pub(crate) fn verify_signature(
    signer: &PublicKeyBytes,
    signature: &[u8],
    message: &[u8],
) -> Result<(), Code> {
    let key = VerifyingKey::from_sec1_bytes(signer).map_err(|_| Code::SecretDecryptFailed)?;
    let signature = Signature::from_der(signature).map_err(|_| Code::SecretDecryptFailed)?;
    key.verify(message, &signature)
        .map_err(|_| Code::SecretDecryptFailed)
}

/// The rows a client may re-wrap to, and the ones it skipped with why (by index), to report.
/// Trust follows chains: a user row accepted here makes that user's signing key a signer for the
/// other rows of this item, until nothing changes.
#[must_use]
pub fn select_recipients<'a>(
    org: OrgId,
    item: ItemId,
    rows: &'a [Recipient],
    trusted: &TrustedSigners,
) -> (Vec<&'a Recipient>, Vec<(usize, Skipped)>) {
    let mut trusted = trusted.clone();
    let mut accepted = vec![false; rows.len()];
    loop {
        let mut grew = false;
        for (index, row) in rows.iter().enumerate() {
            if !accepted[index] && check_recipient(org, item, row, &trusted).is_ok() {
                accepted[index] = true;
                if let Some(key) = row.signing_key {
                    grew |= !trusted.contains(&key);
                    trusted.trust(key);
                }
            }
        }
        if !grew {
            break;
        }
    }
    // Trust only grew, so a row still not accepted fails even against the final set.
    let mut chosen = Vec::new();
    let mut skipped = Vec::new();
    for ((index, row), taken) in rows.iter().enumerate().zip(accepted) {
        if taken {
            chosen.push(row);
        } else if let Err(reason) = check_recipient(org, item, row, &trusted) {
            skipped.push((index, reason));
        }
    }
    (chosen, skipped)
}
