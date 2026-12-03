//! A fake control plane and browser for the enrolment tests. Every value is made up.
#![allow(dead_code)]

use bma_approval::GateSet;
use bma_approval::approvers::{Format, Signature};
use bma_approval::encoding::{b64u, sha256, sha256_hex};
use bma_approval::sig::key_id;
use bma_approval::webauthn::challenge;
use bma_pairing::enrol::{Approved, RelayedApprover};
use bma_pairing::phrase::{PairingInput, approver_keys_sha256, digest, digested_bytes, phrase};
use bma_pairing::{Enrolment, IdentityKey};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature as Ecdsa, SigningKey};
use p256::pkcs8::EncodePublicKey;

pub const ORIGIN: &str = "https://app.example.com";
pub const RP_ID: &str = "app.example.com";
pub const ORG: &str = "0192f0c0-1111-7000-8000-000000000001";
pub const ENROLMENT: &str = "enr_01jabcdefghjkmnpqrstvwxyz0";
pub const USER: &str = "0192f0c0-4444-7000-8000-000000000004";

/// A passkey: a P-256 key and its credential id.
pub struct Passkey {
    pub key: SigningKey,
    pub spki: Vec<u8>,
    pub device: String,
    pub user: String,
}

impl Passkey {
    pub fn new(seed: u8, user: &str) -> Self {
        let key = SigningKey::from_slice(&[seed; 32]).unwrap();
        let spki = key.verifying_key().to_public_key_der().unwrap().into_vec();
        Self {
            key,
            spki,
            device: format!("cred-{seed}"),
            user: user.to_owned(),
        }
    }

    pub fn relayed(&self) -> RelayedApprover {
        RelayedApprover {
            device: self.device.clone(),
            user: self.user.clone(),
            name: "Laptop passkey".to_owned(),
            spki: b64u(&self.spki),
        }
    }

    /// `passkeyStepUp` over the 64 hex characters of `digest_hex`, from `origin`.
    pub fn assert(&self, digest_hex: &str, origin: &str) -> Signature {
        let nonce = [3_u8; 32];
        let client = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"{origin}","crossOrigin":false}}"#,
            b64u(&challenge(&nonce, digest_hex.as_bytes(), &self.user)),
        );
        let mut data = sha256(RP_ID.as_bytes()).to_vec();
        data.extend_from_slice(&[0x05, 0, 0, 0, 1]);
        let mut signed = data.clone();
        signed.extend_from_slice(&sha256(client.as_bytes()));
        let sig: Ecdsa = self.key.sign(&signed);
        Signature {
            fmt: Format::Webauthn,
            user: self.user.clone(),
            key: key_id(&self.spki),
            nonce32: Some(b64u(&nonce)),
            authenticator_data: Some(b64u(&data)),
            client_data_json: Some(b64u(client.as_bytes())),
            sig: b64u(sig.to_der().as_bytes()),
        }
    }
}

/// The helper's own side.
pub struct Helper {
    pub key: IdentityKey,
    pub vault_public: Vec<u8>,
}

impl Helper {
    pub fn new() -> Self {
        Self {
            key: IdentityKey::from_bytes(&[11; 32]).unwrap(),
            vault_public: vec![4; 65],
        }
    }

    pub fn enrolment(&self) -> Enrolment<'_> {
        Enrolment {
            key: &self.key,
            vault_public: &self.vault_public,
            origin: ORIGIN,
            enrolment_id: ENROLMENT,
        }
    }
}

/// What the browser saw: the keys the server relayed to it, and its passkey.
pub struct Browser<'a> {
    pub identity_spki: Vec<u8>,
    pub vault_public: Vec<u8>,
    pub approvers: Vec<&'a Passkey>,
    pub gates: GateSet,
}

impl Browser<'_> {
    pub fn input(&self) -> PairingInput {
        let hashes: Vec<String> = self.approvers.iter().map(|p| key_id(&p.spki)).collect();
        PairingInput {
            enrolment_id: ENROLMENT.to_owned(),
            org: ORG.to_owned(),
            identity_public_sha256: key_id(&self.identity_spki),
            vault_public_sha256: sha256_hex(&self.vault_public),
            approver_keys_sha256: approver_keys_sha256(&hashes),
            gate_set_sha256: self.gates.sha256(),
            origin: ORIGIN.to_owned(),
        }
    }

    pub fn digest_hex(&self) -> String {
        sha256_hex(&digested_bytes(&self.input()))
    }

    pub fn words(&self) -> String {
        phrase(&digest(&self.input())).join(" ")
    }
}

/// The poll answer a server builds: `relayed` keys, an assertion by `signer`.
pub fn approved(relayed: &[&Passkey], assertion: Signature, gates: GateSet) -> Approved {
    Approved {
        helper_id: "hlp_01jabcdefghjkmnpqrstvwxyz0".to_owned(),
        org: ORG.to_owned(),
        org_slug: "acme".to_owned(),
        approvers: relayed.iter().map(|p| p.relayed()).collect(),
        assertion: Some(assertion),
        gates,
        origins: vec![ORIGIN.to_owned()],
        rp_id: RP_ID.to_owned(),
    }
}
