//! Known answers: `vectors/vault-v1.json`. Each vector is replayed from its inputs, and each
//! output is opened with the AAD, `info` or statement written out as text in the file, so the
//! bytes are checked against the format's words and not only against this crate.
//!
//! RFC 9180 A.3 runs whole in `src/hpke_a3.rs`; here its keys drive the format suite's vector.
//! `cargo test -p bma-vault --test vectors -- --ignored` rewrites the file after a deliberate
//! format change, which is a new format byte (CLAUDE.md, the vault crate's docs).
#![cfg(test)]

mod common;

use std::fs;
use std::path::PathBuf;

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Nonce, Payload};
use bma_vault::envelope;
use bma_vault::hpke::{self, Decapsulator, KeyPair};
use bma_vault::{RecoveryKey, unwrap_item_key};
use common::fixed::{self, PASSPHRASE};
use common::{ITEM, ORG, VALUE, address, hex, unhex, value_of};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use serde_json::Value;

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/vault-v1.json")
}

fn file() -> Value {
    serde_json::from_str(&fs::read_to_string(path()).unwrap()).unwrap()
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} is missing"))
}

#[test]
fn the_file_is_what_the_inputs_produce() {
    assert_eq!(file(), fixed::vectors());
}

#[test]
#[ignore = "rewrites vectors/vault-v1.json"]
fn write_the_file() {
    let text = serde_json::to_string_pretty(&fixed::vectors()).unwrap() + "\n";
    fs::write(path(), text).unwrap();
}

#[test]
fn hpke_vector_opens_and_uses_a3_keys() {
    let vector = &file()["hpke"][0];
    let sender = KeyPair::derive(&unhex(text(vector, "ikm_e"))).unwrap();
    let receiver = KeyPair::derive(&unhex(text(vector, "ikm_r"))).unwrap();
    assert_eq!(hex(sender.public_key()), text(vector, "pk_em"));
    assert_eq!(hex(receiver.public_key()), text(vector, "pk_rm"));
    assert_eq!(
        text(vector, "enc"),
        text(vector, "pk_em"),
        "enc is the ephemeral key"
    );
    let enc = unhex(text(vector, "enc")).try_into().unwrap();
    let pt = hpke::open(
        &receiver,
        &enc,
        &unhex(text(vector, "info")),
        &unhex(text(vector, "aad")),
        &unhex(text(vector, "ct")),
    )
    .unwrap();
    assert_eq!(hex(&pt), text(vector, "pt"));
}

#[test]
fn item_vectors_decrypt_under_the_written_aad() {
    let items = file()["items"].as_array().unwrap().clone();
    assert_eq!(items.len(), 2);
    for vector in items {
        let sealed = unhex(text(&vector, "sealed"));
        assert_eq!(&sealed[..2], [0x01, 0x01], "format and suite bytes");
        assert_eq!(hex(&sealed[2..14]), text(&vector, "nonce"));
        let cipher = Aes256Gcm::new_from_slice(&unhex(text(&vector, "item_key"))).unwrap();
        let nonce = Nonce::<Aes256Gcm>::try_from(&sealed[2..14]).unwrap();
        let aad = text(&vector, "aad").as_bytes();
        let plain = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &sealed[14..],
                    aad,
                },
            )
            .unwrap();
        assert_eq!(String::from_utf8(plain).unwrap(), text(&vector, "plain"));
        let key = bma_vault::ItemKey::from_bytes(&unhex(text(&vector, "item_key"))).unwrap();
        assert!(bma_vault::open_item(&address(ORG, ITEM, 3), &sealed, &key).is_ok());
    }
    let value = &file()["items"][0];
    assert!(text(value, "plain").starts_with(
        r#"{"binding":{"allow_private":false,"hosts":["api.example.com"],"ports":[443]}"#
    ));
    let opened = bma_vault::open_item(
        &address(ORG, ITEM, 3),
        &unhex(text(value, "sealed")),
        &bma_vault::ItemKey::from_bytes(&[0x11; 32]).unwrap(),
    )
    .unwrap();
    assert_eq!(value_of(&opened), VALUE);
}

#[test]
fn wrap_vector_opens_with_the_written_info() {
    let vector = &file()["wraps"][0];
    let helper = KeyPair::derive(&unhex(text(vector, "recipient_ikm"))).unwrap();
    assert_eq!(hex(helper.public_key()), text(vector, "recipient_public"));
    let wrap = unhex(text(vector, "wrap"));
    assert_eq!(wrap.len(), bma_vault::wrap::WRAP_LEN);
    let enc = wrap[2..67].try_into().unwrap();
    let key = hpke::open(
        &helper,
        &enc,
        text(vector, "info").as_bytes(),
        &[],
        &wrap[67..],
    )
    .unwrap();
    assert_eq!(hex(&key), text(vector, "item_key"));
    assert!(unwrap_item_key(&address(ORG, ITEM, 3), &wrap, &helper).is_ok());
}

#[test]
fn envelope_vectors_open_to_the_vector_uvk() {
    let file = file();
    let expected = fixed::uvk().public();
    assert_eq!(hex(&expected.hpke), text(&file["uvk"], "hpke_public"));
    assert_eq!(expected.fingerprint(), text(&file["uvk"], "fingerprint"));
    let envelopes = file["envelopes"].as_array().unwrap();
    assert_eq!(envelopes.len(), 3);
    let passphrase = unhex(text(&envelopes[0], "envelope"));
    assert_eq!(&passphrase[..2], [0x01, 0x01]);
    assert_eq!(
        &passphrase[18..30],
        [0, 0, 0x80, 0, 0, 0, 0, 2, 0, 0, 0, 1],
        "m, t, p"
    );
    let opened = envelope::open_passphrase(&passphrase, PASSPHRASE, &expected).unwrap();
    assert_eq!(opened.public(), expected);

    let device = KeyPair::derive(&unhex(text(&envelopes[1], "device_ikm"))).unwrap();
    let bytes = unhex(text(&envelopes[1], "envelope"));
    let enc = bytes[2..67].try_into().unwrap();
    let secret = hpke::open(
        &device,
        &enc,
        text(&envelopes[1], "info").as_bytes(),
        &[],
        &bytes[67..],
    )
    .unwrap();
    assert_eq!(secret.len(), 64);
    assert_eq!(
        envelope::open_device(&bytes, &device, &expected)
            .unwrap()
            .public(),
        expected
    );

    let recovery = RecoveryKey::parse(text(&envelopes[2], "recovery_key")).unwrap();
    let bytes = unhex(text(&envelopes[2], "envelope"));
    assert_eq!(
        envelope::open_recovery(&bytes, &recovery, &expected)
            .unwrap()
            .public(),
        expected
    );
}

#[test]
fn attestation_vector_verifies_over_the_written_statement() {
    let vector = &file()["attestations"][0];
    let key = VerifyingKey::from_sec1_bytes(&unhex(text(vector, "signer_public"))).unwrap();
    let signature = Signature::from_der(&unhex(text(vector, "signature_der"))).unwrap();
    key.verify(text(vector, "statement").as_bytes(), &signature)
        .unwrap();
    assert_eq!(
        text(vector, "signer_public"),
        hex(&fixed::uvk().public().signing)
    );
}

#[test]
fn version_vector_verifies_over_the_written_statement() {
    let vector = &file()["versions"][0];
    let key = VerifyingKey::from_sec1_bytes(&unhex(text(vector, "signer_public"))).unwrap();
    let signature = Signature::from_der(&unhex(text(vector, "signature_der"))).unwrap();
    key.verify(text(vector, "statement").as_bytes(), &signature)
        .unwrap();
    let sealed = unhex(text(&file()["items"][0], "sealed"));
    assert_eq!(
        bma_vault::format::sha256_hex(&sealed),
        text(vector, "ciphertext_sha256")
    );
}
