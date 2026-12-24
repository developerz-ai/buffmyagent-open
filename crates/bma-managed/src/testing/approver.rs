//! An approver's key and the statements it signs, as a phone would.

use bma_vault::OsRandom;
use bma_vault::format::sha256_hex;
use bma_vault::managed::plain::new_entry_nonce;
use bma_vault::managed::{CarryStatement, GateChange, ManagedAddress, SignedGates};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::EncodePublicKey;

/// An approver's P-256 key, made from a seed.
pub struct Approver {
    key: SigningKey,
    /// The public key, SPKI DER.
    pub spki: Vec<u8>,
}

impl Approver {
    /// The approver of `seed` (1 to 255).
    #[must_use]
    pub fn new(seed: u8) -> Self {
        let key = SigningKey::from_slice(&[seed; 32]).unwrap();
        let spki = key.verifying_key().to_public_key_der().unwrap().into_vec();
        Self { key, spki }
    }

    /// The key's id: SHA-256 of the SPKI, as `signed_gates.approver_keys_sha256` lists it.
    #[must_use]
    pub fn key_sha256(&self) -> String {
        sha256_hex(&self.spki)
    }

    /// A DER signature over `message`.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signature: Signature = self.key.sign(message);
        signature.to_der().as_bytes().to_vec()
    }

    /// The gates `classes`, approved by this key alone.
    #[must_use]
    pub fn gates(&self, classes: &[&str]) -> SignedGates {
        let classes = classes.iter().map(|class| (*class).to_owned()).collect();
        SignedGates::new(vec![self.key_sha256()], classes).unwrap()
    }
}

/// The statement that changes the gates of the secret at `address` (its current version), good
/// for the first hour of a test world.
#[must_use]
pub fn gate_change(address: ManagedAddress, signed_gates: Option<SignedGates>) -> Vec<u8> {
    gate_change_until(address, signed_gates, super::START + 3600)
}

/// [`gate_change`] that expires at `exp` (Unix seconds).
#[must_use]
pub fn gate_change_until(
    address: ManagedAddress,
    signed_gates: Option<SignedGates>,
    exp: u64,
) -> Vec<u8> {
    GateChange {
        address,
        signed_gates,
        nonce: new_entry_nonce(&mut OsRandom).unwrap(),
        exp,
    }
    .to_bytes()
    .unwrap()
}

/// The statement that lets `entry` raise `fields` of the secret at `address` (the version the
/// carry makes), until `exp` (Unix seconds).
#[must_use]
pub fn carry_statement(
    address: ManagedAddress,
    fields: &[&str],
    entry: &[u8],
    exp: u64,
) -> Vec<u8> {
    CarryStatement {
        address,
        fields: fields.iter().map(|name| (*name).to_owned()).collect(),
        entry_sha256: sha256_hex(entry),
        exp,
    }
    .to_bytes()
    .unwrap()
}
