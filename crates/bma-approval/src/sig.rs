//! ECDSA P-256 over SHA-256, DER signatures, SPKI public keys (101 contracts, "Signature
//! encoding"; 108/01 "Signing rule"). High-S and low-S are both accepted; a signature with
//! trailing bytes is refused.

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;

use crate::encoding::sha256_hex;

/// The id a signature names its key by: SHA-256 of the SPKI DER, 64 lowercase hex.
#[must_use]
pub fn key_id(spki_der: &[u8]) -> String {
    sha256_hex(spki_der)
}

/// `true` when `spki_der` is a P-256 public key.
#[must_use]
pub fn is_p256_spki(spki_der: &[u8]) -> bool {
    VerifyingKey::from_public_key_der(spki_der).is_ok()
}

/// `true` only for a valid DER ECDSA P-256 signature by `spki_der` over `message` (hashed with
/// SHA-256 here: the signed message is the canonical bytes, never a hash of the hash).
#[must_use]
pub fn verify_p256(spki_der: &[u8], message: &[u8], der: &[u8]) -> bool {
    let Ok(key) = VerifyingKey::from_public_key_der(spki_der) else {
        return false;
    };
    let Ok(signature) = Signature::from_der(der) else {
        return false;
    };
    // `from_der` reads one SEQUENCE; re-encoding must give the same bytes, so nothing trails it
    // and no second spelling of one signature is accepted.
    if signature.to_der().as_bytes() != der {
        return false;
    }
    let signature = signature.normalize_s();
    key.verify(message, &signature).is_ok()
}
