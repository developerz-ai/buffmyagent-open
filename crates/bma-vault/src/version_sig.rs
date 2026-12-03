//! Who wrote an item version. A wrap is HPKE base mode, which anyone holding a recipient's
//! public key can make, so a wrap proves nothing about its author. Every item version therefore
//! carries an ECDSA P-256 signature by its writer's user vault signing key over the JCS of
//! `{"ciphertext_sha256":…,"ctx":"bma-vault/v1/item-version","item":…,"org":…,"version":…}`,
//! and an executor uses an item only when that signer is one it pinned ([`TrustedSigners`]).
//! Without it the cloud could seal an item of its own, with its own binding, and point it at a
//! real vendor token.

use bma_types::Code;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, Signature};

use crate::attest::{TrustedSigners, verify_signature};
use crate::format::sha256_hex;
use crate::hpke::PublicKeyBytes;
use crate::item::ItemAddress;
use crate::keys::UserVaultKey;

fn statement(address: &ItemAddress, ciphertext: &[u8]) -> Result<Vec<u8>, Code> {
    address.context(
        "bma-vault/v1/item-version",
        &[("ciphertext_sha256", &sha256_hex(ciphertext))],
    )
}

/// The writer's signature over one sealed item version: DER.
///
/// # Errors
///
/// `X_SECRET_VALUE_INVALID` for a version outside 1 to 2^53 - 1.
pub fn sign_version(
    writer: &UserVaultKey,
    address: &ItemAddress,
    ciphertext: &[u8],
) -> Result<Vec<u8>, Code> {
    let signature: Signature = writer.signing_key().sign(&statement(address, ciphertext)?);
    Ok(DerSignature::from(signature).as_bytes().to_vec())
}

/// Checks that a trusted signer wrote this ciphertext for this address.
///
/// # Errors
///
/// `X_SECRET_DECRYPT_FAILED` for an untrusted signer, a signature over anything else, or a
/// malformed one.
pub fn verify_version(
    address: &ItemAddress,
    ciphertext: &[u8],
    signer: &PublicKeyBytes,
    signature: &[u8],
    trusted: &TrustedSigners,
) -> Result<(), Code> {
    if !trusted.contains(signer) {
        return Err(Code::SecretDecryptFailed);
    }
    let message = statement(address, ciphertext).map_err(|_| Code::SecretDecryptFailed)?;
    verify_signature(signer, signature, &message)
}
