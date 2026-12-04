//! Known answers: `vectors/managed-vault-v1.json`. The file must be what the fixed inputs produce,
//! each output must open under the AAD, `info` or statement written out as text in the file, and
//! each reject case must be refused with its code.
//!
//! `cargo test -p bma-vault --test managed_vectors -- --ignored` rewrites the file after a
//! deliberate format change (a new format byte); `bin/vectors --pin-vault managed-vault-v1` pins
//! it.
#![cfg(test)]

mod common;
mod managed_support;

use std::fs;
use std::path::PathBuf;
use std::str::FromStr;

use bma_types::{ItemId, OrgId};
use bma_vault::hpke::{self, KeyPair};
use bma_vault::managed::{
    DataKey, EntryInfo, ManagedAddress, OrgKey, Pointer, SignedCertificate, open_entry,
    open_envelope, peek_envelope, unwrap_data_key,
};
use ed25519_dalek::{Signature, VerifyingKey};
use managed_support::fixed::{self, base64url};
use managed_support::{VALUE, gcm, hex, unhex, value};
use serde_json::Value;

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/managed-vault-v1.json")
}

fn file() -> Value {
    serde_json::from_str(&fs::read_to_string(path()).unwrap()).unwrap()
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} is missing"))
}

fn address_of(vector: &Value) -> ManagedAddress {
    ManagedAddress {
        org: OrgId::from_str(text(vector, "org")).unwrap(),
        secret: ItemId::from_str(text(vector, "secret")).unwrap(),
        version: vector["version"].as_u64().unwrap(),
    }
}

#[test]
fn managed_vectors_file_is_what_the_inputs_produce() {
    assert_eq!(file(), fixed::vectors());
}

#[test]
#[ignore = "rewrites vectors/managed-vault-v1.json"]
fn managed_vectors_write_the_file() {
    let text = serde_json::to_string_pretty(&fixed::vectors()).unwrap() + "\n";
    fs::write(path(), text).unwrap();
}

#[test]
fn managed_vector_data_key_wrap_opens_under_the_written_aad() {
    let file = file();
    let wrap = &file["data_key_wrap"];
    let wrapped = unhex(text(wrap, "wrapped"));
    assert_eq!(hex(&wrapped[..12]), text(wrap, "nonce"));
    let key = gcm(
        &unhex(text(&file["inputs"], "org_key")),
        &wrapped[..12],
        text(wrap, "aad").as_bytes(),
        &wrapped[12..],
        false,
    );
    assert_eq!(hex(&key), text(&file["inputs"], "data_key"));
    let org_key = OrgKey::from_bytes(&unhex(text(&file["inputs"], "org_key"))).unwrap();
    assert!(unwrap_data_key(&org_key, &address_of(&file["inputs"]), &wrapped).is_ok());
}

#[test]
fn managed_vector_envelopes_open_under_the_written_aad() {
    let file = file();
    for name in ["envelope", "envelope_extension"] {
        envelope_opens(&file, &file[name]);
    }
    let gated = text(&file["envelope"], "aad");
    assert!(gated.contains(r#""extension_keys_sha256":[]"#) && gated.contains("classes"));
    let released = text(&file["envelope_extension"], "aad");
    assert!(released.contains(r#""signed_gates":null"#));
    assert!(!released.contains(r#""extension_keys_sha256":[]"#));
}

fn envelope_opens(file: &Value, vector: &Value) {
    let bytes = unhex(text(vector, "bytes"));
    let aad = text(vector, "aad");
    assert_eq!(&bytes[..2], [0x02, 0x01], "format and suite bytes");
    assert_eq!(&bytes[2..6], 7u32.to_be_bytes(), "root version");
    assert_eq!(hex(&bytes[6..22]), text(&file["inputs"], "dk_id"));
    assert_eq!(
        &bytes[26..26 + aad.len()],
        aad.as_bytes(),
        "header in clear"
    );
    let rest = &bytes[26 + aad.len()..];
    assert_eq!(hex(&rest[..12]), text(vector, "nonce"));
    let data_key = unhex(text(&file["inputs"], "data_key"));
    let plain = gcm(&data_key, &rest[..12], aad.as_bytes(), &rest[12..], false);
    assert_eq!(String::from_utf8(plain).unwrap(), text(vector, "plain"));
    assert_eq!(
        bma_vault::format::sha256_hex(aad.as_bytes()),
        text(vector, "aad_sha256")
    );
    let header = peek_envelope(&bytes).unwrap();
    assert_eq!(hex(&header.aad_sha256), text(vector, "aad_sha256"));
    let opened = open_envelope(
        &bytes,
        &address_of(&file["inputs"]),
        &DataKey::from_bytes(&data_key).unwrap(),
    )
    .unwrap();
    assert_eq!(value(&opened), VALUE);
    assert!(text(vector, "plain").contains(&format!(r#""value":"{}""#, base64url(VALUE))));
}

#[test]
fn managed_vector_entry_opens_with_the_written_info() {
    let file = file();
    let vector = &file["entry"];
    let sealed = unhex(text(vector, "sealed"));
    let key = KeyPair::derive(&unhex(text(&file["inputs"], "entry_ikm"))).unwrap();
    let enc = sealed[2..67].try_into().unwrap();
    let plain = hpke::open(
        &key,
        &enc,
        text(vector, "info").as_bytes(),
        &[],
        &sealed[67..],
    )
    .unwrap();
    assert_eq!(std::str::from_utf8(&plain).unwrap(), text(vector, "plain"));
    let info = EntryInfo {
        address: address_of(&file["inputs"]),
        key_id: text(&file["inputs"], "key_id").into(),
    };
    assert_eq!(info.to_bytes().unwrap(), text(vector, "info").as_bytes());
    assert_eq!(value(&open_entry(&key, &info, &sealed).unwrap()), VALUE);
}

#[test]
fn managed_vector_certificate_verifies_over_the_written_bytes() {
    let file = file();
    let wire: Value = serde_json::from_str(text(&file["certificate"], "wire")).unwrap();
    let root: [u8; 32] = unhex(text(&file["inputs"], "root_public"))
        .try_into()
        .unwrap();
    let signed = SignedCertificate::from_json_text(text(&file["certificate"], "wire")).unwrap();
    assert_eq!(hex(&signed.signature), text(&wire, "signature"));
    VerifyingKey::from_bytes(&root)
        .unwrap()
        .verify_strict(
            text(&file["certificate"], "signed_bytes").as_bytes(),
            &Signature::from_bytes(&signed.signature),
        )
        .unwrap();
    let now = file["inputs"]["now"].as_u64().unwrap();
    let public = signed.verify(&root, now).unwrap();
    assert_eq!(
        hex(public.public_key()),
        text(&file["inputs"], "entry_public")
    );
}

#[test]
fn managed_vector_pointer_and_statements_read_back() {
    let file = file();
    let pointer = Pointer::from_bytes(text(&file, "pointer").as_bytes()).unwrap();
    assert_eq!(pointer.dk_id.to_hex(), text(&file["inputs"], "dk_id"));
    assert_eq!(
        hex(&pointer.aad_sha256),
        text(&file["envelope"], "aad_sha256")
    );
    let change =
        bma_vault::managed::GateChange::from_bytes(text(&file, "gate_change").as_bytes()).unwrap();
    assert_eq!(change.address, address_of(&file["inputs"]));
    let org = OrgId::from_str(text(&file["inputs"], "org")).unwrap();
    assert_eq!(
        bma_vault::managed::org_key_aad(org).unwrap(),
        text(&file, "org_key_aad").as_bytes()
    );
    assert_eq!(
        bma_vault::managed::entry_key_aad(text(&file["inputs"], "key_id")).unwrap(),
        text(&file, "entry_key_aad").as_bytes()
    );
}

#[test]
fn managed_vector_rejects_are_refused_with_their_code() {
    let file = file();
    let inputs = &file["inputs"];
    let data_key = DataKey::from_bytes(&unhex(text(inputs, "data_key"))).unwrap();
    let entry_key = KeyPair::derive(&unhex(text(inputs, "entry_ikm"))).unwrap();
    let rejects = file["rejects"].as_array().unwrap();
    assert_eq!(rejects.len(), 15);
    for case in rejects {
        let name = text(case, "name");
        let refused = match text(case, "kind") {
            "envelope" => {
                open_envelope(&unhex(text(case, "envelope")), &address_of(case), &data_key).err()
            }
            "entry" => {
                let info = EntryInfo {
                    address: address_of(case),
                    key_id: text(case, "key_id").into(),
                };
                open_entry(&entry_key, &info, &unhex(text(case, "entry"))).err()
            }
            "certificate" => {
                let root: [u8; 32] = unhex(text(case, "root_public")).try_into().unwrap();
                SignedCertificate::from_json_text(text(case, "certificate"))
                    .and_then(|signed| signed.verify(&root, case["now"].as_u64().unwrap()))
                    .err()
            }
            other => panic!("{name}: unknown kind {other}"),
        };
        assert_eq!(
            refused.map(|code| code.as_str()),
            Some(text(case, "code")),
            "{name}"
        );
    }
}
