//! Counting approvers: each signature by a pinned, active key of a high enough tier, verified
//! over the bytes about to be released. Two devices of one person are one approver.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::encoding::{b64u_decode, sha256_hex};
use crate::gates::MAX_QUORUM;
use crate::pins::{Pins, Tier};
use crate::reason::Reason;
use crate::sig::verify_p256;
use crate::webauthn::{self, Evidence, RelyingParty};

/// The most signatures one proof or statement may carry: twice the largest quorum.
pub const MAX_SIGNATURES: usize = 2 * MAX_QUORUM as usize;

/// How a signature was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    /// A passkey assertion over the derived step-up challenge.
    Webauthn,
    /// ECDSA P-256 over the bytes themselves (a phone's key).
    P256,
}

/// One signature of an `ApprovalProof` or a statement (`106/01`). Binary members are base64url.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    /// How it was made.
    pub fmt: Format,
    /// The person.
    pub user: String,
    /// The key id: SHA-256 hex of its SPKI.
    pub key: String,
    /// `webauthn`: the 32-byte nonce.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce32: Option<String>,
    /// `webauthn`: authenticator data.
    #[serde(
        default,
        rename = "authenticatorData",
        skip_serializing_if = "Option::is_none"
    )]
    pub authenticator_data: Option<String>,
    /// `webauthn`: client data JSON.
    #[serde(
        default,
        rename = "clientDataJSON",
        skip_serializing_if = "Option::is_none"
    )]
    pub client_data_json: Option<String>,
    /// DER signature.
    pub sig: String,
}

/// Checks that `signatures` hold at least `quorum` distinct people, each by an active pinned key
/// of tier `tier` or above, over `message`. A passkey signs the step-up challenge of the 64 hex
/// characters of SHA-256(`message`), the same digest the app asked `passkeyStepUp` for.
///
/// # Errors
///
/// [`Reason::Missing`] with no signature at all, else the first signature's failure
/// ([`Reason::UnknownKey`], [`Reason::LowTier`], [`Reason::BadSignature`]), else
/// [`Reason::TooFew`].
pub fn count(
    pins: &Pins,
    signatures: &[Signature],
    message: &[u8],
    tier: Tier,
    quorum: u8,
) -> Result<(), Reason> {
    if signatures.is_empty() {
        return Err(Reason::Missing);
    }
    // Each signature costs a P-256 verification: more than any quorum needs is refused unread.
    if signatures.len() > MAX_SIGNATURES {
        return Err(Reason::BadSignature);
    }
    let digest = sha256_hex(message);
    let mut people = BTreeSet::new();
    let mut first_failure = None;
    for signature in signatures {
        match one(pins, signature, message, digest.as_bytes(), tier) {
            Ok(()) => {
                people.insert(signature.user.as_str());
            }
            Err(reason) => {
                first_failure.get_or_insert(reason);
            }
        }
    }
    if people.len() >= usize::from(quorum.max(1)) {
        return Ok(());
    }
    Err(first_failure.unwrap_or(Reason::TooFew))
}

fn one(
    pins: &Pins,
    signature: &Signature,
    message: &[u8],
    digest: &[u8],
    tier: Tier,
) -> Result<(), Reason> {
    let found = pins.find_active(&signature.key).ok_or(Reason::UnknownKey)?;
    if found.pin.user != signature.user {
        return Err(Reason::BadSignature);
    }
    if found.tier < tier {
        return Err(Reason::LowTier);
    }
    let sig = b64u_decode(&signature.sig).ok_or(Reason::BadSignature)?;
    let verified = match signature.fmt {
        Format::P256 => verify_p256(&found.spki, message, &sig),
        Format::Webauthn => {
            let decode = |field: &Option<String>| field.as_deref().and_then(b64u_decode);
            let (Some(nonce32), Some(data), Some(client)) = (
                decode(&signature.nonce32),
                decode(&signature.authenticator_data),
                decode(&signature.client_data_json),
            ) else {
                return Err(Reason::BadSignature);
            };
            let party = RelyingParty {
                origins: &pins.origins,
                rp_id: &pins.rp_id,
            };
            let evidence = Evidence {
                nonce32: &nonce32,
                authenticator_data: &data,
                client_data_json: &client,
                sig: &sig,
            };
            webauthn::verify(party, &found.spki, evidence, digest, &signature.user).is_ok()
        }
    };
    if verified {
        Ok(())
    } else {
        Err(Reason::BadSignature)
    }
}
