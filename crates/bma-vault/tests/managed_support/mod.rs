//! Shared by the managed vault tests: fixed keys, a sample plaintext with a made-up value, and
//! helpers that read what the crate keeps private (a plaintext's text) with the raw ciphers.
#![allow(dead_code, clippy::unwrap_used, clippy::panic)]

pub mod fixed;
pub mod form_rejects;
pub mod forms;

use std::str::FromStr;

use bma_types::{ItemId, OrgId};
use bma_vault::format::sha256_hex;
use bma_vault::hpke::{Decapsulator, KeyPair};
use bma_vault::managed::{
    DataKey, DkId, EntryCertificate, EntryInfo, EntryPublic, ManagedAddress, ManagedContent,
    ManagedPlain, OfflineRoot, OrgKey, SignedGates,
};
use bma_vault::{Injection, ItemBinding, SecretValue};
use zeroize::Zeroizing;

#[allow(unused_imports)] // Each test file uses some of them.
pub use crate::common::{ITEM, ORG, OTHER_ITEM, OTHER_ORG, USER, VALUE, hex, stream, unhex};

pub const KEY_ID: &str = "entry-2026-01";
pub const ROOT_VERSION: u32 = 7;
pub const NOW: u64 = 1_893_456_000;
pub const NOT_BEFORE: u64 = NOW - 86_400;
pub const NOT_AFTER: u64 = NOW + 365 * 86_400;
/// 16 bytes 0x00..0x0f in base64url.
pub const ENTRY_NONCE: &str = "AAECAwQFBgcICQoLDA0ODw";

pub fn at(org: &str, secret: &str, version: u64) -> ManagedAddress {
    ManagedAddress {
        org: OrgId::from_str(org).unwrap(),
        secret: ItemId::from_str(secret).unwrap(),
        version,
    }
}

pub fn here() -> ManagedAddress {
    at(ORG, ITEM, 3)
}

pub fn org_key() -> OrgKey {
    OrgKey::from_bytes(&[0x31; 32]).unwrap()
}

pub fn data_key() -> DataKey {
    DataKey::from_bytes(&[0x32; 32]).unwrap()
}

pub fn dk_id() -> DkId {
    DkId([0x33; 16])
}

pub fn entry_key() -> KeyPair {
    KeyPair::derive(&[0x34; 32]).unwrap()
}

pub fn root() -> OfflineRoot {
    OfflineRoot::from_seed(&[0x35; 32])
}

pub fn other_root() -> OfflineRoot {
    OfflineRoot::from_seed(&[0x36; 32])
}

pub fn ephemeral() -> KeyPair {
    KeyPair::derive(&[0x37; 32]).unwrap()
}

pub fn certificate() -> EntryCertificate {
    EntryCertificate {
        key_id: KEY_ID.into(),
        public_key: *entry_key().public_key(),
        not_before: NOT_BEFORE,
        not_after: NOT_AFTER,
    }
}

/// The entry key, as a client gets it: through the root's signature.
pub fn entry_public() -> EntryPublic {
    root()
        .sign(certificate())
        .unwrap()
        .verify(&root().public_key(), NOW)
        .unwrap()
}

pub fn info(address: ManagedAddress, key_id: &str) -> EntryInfo {
    EntryInfo {
        address,
        key_id: key_id.into(),
    }
}

pub fn gates() -> SignedGates {
    SignedGates::new(
        vec![sha256_hex(b"approver-key-1")],
        vec!["payment".into(), "destroy_data".into()],
    )
    .unwrap()
}

pub fn extension_key() -> String {
    sha256_hex(b"extension-device-1")
}

/// The sample plaintext: signed gates on, tagged for its `payment` class, no extension switch
/// (a secret under signed gates is never released).
pub fn plain(value: &[u8]) -> ManagedPlain {
    ManagedPlain {
        content: ManagedContent::Value(SecretValue::new(Zeroizing::new(value.to_vec())).unwrap()),
        binding: ItemBinding {
            hosts: vec!["api.example.com".into()],
            ports: vec![443],
            allow_private: false,
            database: None,
        },
        inject: Injection::Header {
            name: "x-api-key".into(),
            prefix: String::new(),
        },
        tags: vec!["billing-api".into(), "payments".into()],
        signed_gates: Some(gates()),
        extension_keys_sha256: vec![],
        entry_nonce: ENTRY_NONCE.into(),
        entered_by: USER.into(),
        entered_at: NOW,
    }
}

/// The sample with the extension switch on: no gates, no guarded tag.
pub fn released(value: &[u8]) -> ManagedPlain {
    ManagedPlain {
        tags: vec!["billing-api".into()],
        signed_gates: None,
        extension_keys_sha256: vec![extension_key()],
        ..plain(value)
    }
}

/// A plain sample: no gates, no extension switch.
pub fn bare(value: &[u8]) -> ManagedPlain {
    ManagedPlain {
        signed_gates: None,
        ..plain(value)
    }
}

pub fn value(plain: &ManagedPlain) -> &[u8] {
    let ManagedContent::Value(value) = &plain.content else {
        panic!("a single value");
    };
    value.expose()
}

/// Splits an envelope: (prefix before the header, header, nonce, ciphertext).
pub fn split(envelope: &[u8]) -> (&[u8], &[u8], &[u8], &[u8]) {
    let length = u32::from_be_bytes(envelope[22..26].try_into().unwrap()) as usize;
    let (prefix, rest) = envelope.split_at(26);
    let (header, rest) = rest.split_at(length);
    let (nonce, body) = rest.split_at(12);
    (prefix, header, nonce, body)
}

/// Rebuilds an envelope around another header, keeping the ciphertext.
pub fn with_header(envelope: &[u8], header: &[u8]) -> Vec<u8> {
    let (prefix, _, nonce, body) = split(envelope);
    let length = u32::try_from(header.len()).unwrap().to_be_bytes();
    [&prefix[..22], &length, header, nonce, body].concat()
}

/// AES-256-GCM, for crafting what the crate would never write.
pub fn gcm(key: &[u8], nonce: &[u8], aad: &[u8], msg: &[u8], seal: bool) -> Vec<u8> {
    use aes_gcm::aead::{Aead, KeyInit, Nonce, Payload};
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(key).unwrap();
    let nonce = Nonce::<aes_gcm::Aes256Gcm>::try_from(nonce).unwrap();
    let payload = Payload { msg, aad };
    if seal {
        cipher.encrypt(&nonce, payload).unwrap()
    } else {
        cipher.decrypt(&nonce, payload).unwrap()
    }
}

/// The plaintext text of an envelope sealed under [`data_key`].
pub fn envelope_text(envelope: &[u8]) -> String {
    let (_, header, nonce, body) = split(envelope);
    String::from_utf8(gcm(&[0x32; 32], nonce, header, body, false)).unwrap()
}

/// Seals any plaintext text as an entry, as a hostile browser could.
pub fn raw_entry(info: &EntryInfo, text: &[u8]) -> Vec<u8> {
    let (enc, sealed) = bma_vault::hpke::seal_with_ephemeral(
        entry_key().public_key(),
        &info.to_bytes().unwrap(),
        &[],
        text,
        &ephemeral(),
    )
    .unwrap();
    [&[0x02, 0x01][..], &enc, &sealed].concat()
}
