//! Passkey evidence, verified as Ultimate's `verifyPasskeyEvidence` does
//! (`ultimate@c7f1c6e21:packages/auth/src/passkey-evidence.ts`): the challenge is derived, never
//! the hash itself (106/01 corrects the contract line that said so).
//!
//! `challenge = SHA-256("ultimate.passkey.step-up.v1\0" || nonce32 || u16be(len) || digest || user)`,
//! where `digest` is the 64 hex characters of the signed hash.

use serde::Deserialize;

use crate::encoding::{b64u, sha256};
use crate::sig::verify_p256;

const STEP_UP_TAG: &[u8] = b"ultimate.passkey.step-up.v1\0";
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;

/// Where a passkey assertion may come from: the app origins and the relying party id the
/// enrolment pinned beside the key.
#[derive(Clone, Copy, Debug)]
pub struct RelyingParty<'a> {
    /// Origins a `clientDataJSON` may name, exactly.
    pub origins: &'a [String],
    /// The relying party id whose SHA-256 opens the authenticator data.
    pub rp_id: &'a str,
}

/// One assertion, decoded.
#[derive(Clone, Copy, Debug)]
pub struct Evidence<'a> {
    /// The 32 random bytes the challenge was derived from.
    pub nonce32: &'a [u8],
    /// The authenticator data the signature covers.
    pub authenticator_data: &'a [u8],
    /// The client data the signature covers through its SHA-256.
    pub client_data_json: &'a [u8],
    /// DER ECDSA signature over `authenticator_data || SHA-256(client_data_json)`.
    pub sig: &'a [u8],
}

/// What the browser wrote, as far as a verifier reads it.
#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(default, rename = "crossOrigin")]
    cross_origin: bool,
}

/// Why passkey evidence is refused. Each maps to `bad_signature`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The nonce is not 32 bytes, or the digest is empty or over 1024 bytes.
    Shape,
    /// `clientDataJSON` is not the JSON a browser writes.
    ClientData,
    /// `type` is not `webauthn.get`.
    Type,
    /// The challenge is not derived from this nonce, digest and user.
    Challenge,
    /// The origin is not pinned, or the assertion came from a cross-origin frame.
    Origin,
    /// The authenticator data is short or names another relying party.
    RpId,
    /// User present is clear.
    UserPresent,
    /// User verified is clear.
    UserVerified,
    /// The signature does not verify with the pinned key.
    Signature,
}

/// The step-up challenge for one nonce, digest and user.
#[must_use]
pub fn challenge(nonce32: &[u8], digest: &[u8], user: &str) -> [u8; 32] {
    let length = u16::try_from(digest.len())
        .unwrap_or(u16::MAX)
        .to_be_bytes();
    let mut input = Vec::with_capacity(STEP_UP_TAG.len() + nonce32.len() + 2 + digest.len());
    for part in [STEP_UP_TAG, nonce32, &length, digest, user.as_bytes()] {
        input.extend_from_slice(part);
    }
    sha256(&input)
}

/// Verifies one assertion by the pinned key `spki_der` over `digest`, made by `user`.
///
/// # Errors
///
/// The first check that fails. The challenge is checked before the origin, where Ultimate checks
/// it after: which evidence is accepted is the same, only the reported fault may differ.
pub fn verify(
    party: RelyingParty<'_>,
    spki_der: &[u8],
    evidence: Evidence<'_>,
    digest: &[u8],
    user: &str,
) -> Result<(), Fault> {
    if evidence.nonce32.len() != 32 || digest.is_empty() || digest.len() > 1024 {
        return Err(Fault::Shape);
    }
    let client: ClientData =
        serde_json::from_slice(evidence.client_data_json).map_err(|_| Fault::ClientData)?;
    if client.kind != "webauthn.get" {
        return Err(Fault::Type);
    }
    let expected = b64u(&challenge(evidence.nonce32, digest, user));
    if !bool::from(subtle::ConstantTimeEq::ct_eq(
        client.challenge.as_bytes(),
        expected.as_bytes(),
    )) {
        return Err(Fault::Challenge);
    }
    if client.cross_origin || !party.origins.contains(&client.origin) {
        return Err(Fault::Origin);
    }
    let data = evidence.authenticator_data;
    if data.len() < 37 || data[..32] != sha256(party.rp_id.as_bytes()) {
        return Err(Fault::RpId);
    }
    if data[32] & FLAG_UP == 0 {
        return Err(Fault::UserPresent);
    }
    if data[32] & FLAG_UV == 0 {
        return Err(Fault::UserVerified);
    }
    let mut signed = data.to_vec();
    signed.extend_from_slice(&sha256(evidence.client_data_json));
    if verify_p256(spki_der, &signed, evidence.sig) {
        Ok(())
    } else {
        Err(Fault::Signature)
    }
}
