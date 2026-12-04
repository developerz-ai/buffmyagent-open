//! The managed entry's browser build against the native one, run by `bin/wasm` in headless
//! Chrome: the WASM build writes `vectors/managed-vault-v1.json` byte for byte, the binding seals
//! an entry the native entry key opens, and it refuses a certificate of another root or out of
//! its dates.
#![cfg(all(test, target_arch = "wasm32"))]
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;
mod managed_support;

use bma_vault::managed::open_entry;
use bma_vault::wasm_managed::{seal_managed_entry, verify_entry_certificate};
use managed_support::{
    ITEM, KEY_ID, NOT_AFTER, NOW, ORG, USER, VALUE, certificate, entry_key, extension_key, here,
    info, other_root, root, value,
};
use wasm_bindgen_test::wasm_bindgen_test;

wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

const GATES: &str = r#"{"classes":["payment"],"approver_keys_sha256":["0000000000000000000000000000000000000000000000000000000000000000"]}"#;

/// Seals with the extension switch on and no gates.
fn seal(certificate_json: &str, value: &[u8], tags: Vec<String>) -> Option<Vec<u8>> {
    seal_with(certificate_json, value, tags, "null", vec![extension_key()])
}

fn seal_with(
    certificate_json: &str,
    value: &[u8],
    tags: Vec<String>,
    gates: &str,
    extension_keys: Vec<String>,
) -> Option<Vec<u8>> {
    seal_managed_entry(
        certificate_json,
        &root().public_key(),
        NOW,
        ORG,
        ITEM,
        3,
        value.to_vec(),
        vec!["api.example.com".into()],
        vec![443],
        false,
        None,
        r#"{"kind":"bearer"}"#,
        tags,
        gates,
        extension_keys,
        USER,
        NOW,
    )
    .ok()
}

#[wasm_bindgen_test]
fn managed_wasm_writes_the_native_vectors() {
    let file: serde_json::Value =
        serde_json::from_str(include_str!("../../../vectors/managed-vault-v1.json")).unwrap();
    assert_eq!(file, managed_support::fixed::vectors());
}

#[wasm_bindgen_test]
fn managed_wasm_entry_opens_natively() {
    let wire = root().sign(certificate()).unwrap().to_json_text().unwrap();
    assert_eq!(
        verify_entry_certificate(&wire, &root().public_key(), NOW).ok(),
        Some(KEY_ID.to_owned())
    );
    let sealed = seal(&wire, VALUE, vec!["billing-api".into()]).unwrap();
    let opened = open_entry(&entry_key(), &info(here(), KEY_ID), &sealed).unwrap();
    assert_eq!(value(&opened), VALUE);
    assert_eq!(opened.entry_nonce.len(), 22);
}

#[wasm_bindgen_test]
fn managed_wasm_refuses_a_foreign_or_stale_key_and_bad_fields() {
    let foreign = other_root()
        .sign(certificate())
        .unwrap()
        .to_json_text()
        .unwrap();
    assert!(verify_entry_certificate(&foreign, &root().public_key(), NOW).is_err());
    assert!(seal(&foreign, VALUE, vec![]).is_none());
    let wire = root().sign(certificate()).unwrap().to_json_text().unwrap();
    assert!(verify_entry_certificate(&wire, &root().public_key(), NOT_AFTER + 1).is_err());
    assert!(seal(&wire, b"abc", vec![]).is_none(), "short value");
    assert!(
        seal(&wire, VALUE, vec!["prod".into()]).is_none(),
        "extension on prod"
    );
    let payments = || vec!["payments".to_owned()];
    assert!(
        seal_with(&wire, VALUE, vec![], GATES, vec![extension_key()]).is_none(),
        "extension beside signed gates"
    );
    assert!(seal_with(&wire, VALUE, payments(), GATES, vec![]).is_some());
}
