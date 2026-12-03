//! The browser build against the native one: `wasm-pack test --headless --chrome crates/bma-vault`.
//!
//! Native to WASM: the ciphertexts, wraps and envelopes in `vectors/vault-v1.json` were made and
//! checked natively (`tests/vectors.rs`); here the WASM build opens them, through the bindings
//! where a binding exists. WASM to native: the WASM build seals the same inputs and must produce
//! the same bytes, which the native build opens; and what the bindings write opens with the
//! plain API.
#![cfg(all(test, target_arch = "wasm32"))]
// clippy does not see a `wasm_bindgen_test` as a test, so the test allowances are named here.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use bma_vault::envelope::open_passphrase;
use bma_vault::hpke::{Decapsulator, KeyPair};
use bma_vault::item::seal_item_with_nonce;
use bma_vault::wasm::{VaultHandle, VaultSetupHandle, device_envelope_enc, recover};
use bma_vault::{ItemKey, TrustedSigners, open_item, unwrap_item_key, verify_version};
use common::fixed::{self, PASSPHRASE};
use common::{ITEM, ORG, VALUE, address, hex, unhex, value_of, value_plain};
use serde_json::Value;
use wasm_bindgen::JsError;
use wasm_bindgen_test::wasm_bindgen_test;

wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

fn ok<T>(result: Result<T, JsError>) -> T {
    result.unwrap_or_else(|_| panic!("the binding refused"))
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../../vectors/vault-v1.json")).unwrap()
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap()
}

#[wasm_bindgen_test]
fn the_wasm_build_writes_the_native_bytes() {
    assert_eq!(vectors(), fixed::vectors());
    let sealed = seal_item_with_nonce(
        &address(ORG, ITEM, 3),
        &value_plain(VALUE),
        &ItemKey::from_bytes(&[0x11; 32]).unwrap(),
        &[0x21; 12],
    )
    .unwrap();
    assert_eq!(hex(&sealed), text(&vectors()["items"][0], "sealed"));
}

#[wasm_bindgen_test]
fn the_bindings_open_what_native_sealed() {
    let file = vectors();
    let (hpke, signing) = (
        unhex(text(&file["uvk"], "hpke_public")),
        unhex(text(&file["uvk"], "signing_public")),
    );
    let envelopes = &file["envelopes"];
    let vault = ok(VaultHandle::unlock_passphrase(
        &unhex(text(&envelopes[0], "envelope")),
        PASSPHRASE.to_owned(),
        &hpke,
        &signing,
    ));
    assert_eq!(vault.hpke_public(), hpke);

    // The device key would be a WebCrypto key; the page runs deriveBits on the envelope's enc.
    let device_envelope = unhex(text(&envelopes[1], "envelope"));
    let device = KeyPair::derive(&unhex(text(&envelopes[1], "device_ikm"))).unwrap();
    let enc: [u8; 65] = ok(device_envelope_enc(&device_envelope))
        .try_into()
        .unwrap();
    let shared = device.diffie_hellman(&enc).unwrap();
    let vault = ok(VaultHandle::unlock_device(
        &device_envelope,
        shared.to_vec(),
        device.public_key(),
        &hpke,
        &signing,
    ));
    assert_eq!(vault.signing_public(), signing);
    assert!(
        VaultHandle::unlock_device(
            &device_envelope,
            vec![0; 32],
            device.public_key(),
            &hpke,
            &signing
        )
        .is_err()
    );

    let recovered = ok(recover(
        &unhex(text(&envelopes[2], "envelope")),
        text(&envelopes[2], "recovery_key").to_owned(),
        &hpke,
        &signing,
    ));
    assert_eq!(recovered.hpke_public(), hpke);

    let item = &file["items"][0];
    let opened = open_item(
        &address(ORG, ITEM, 3),
        &unhex(text(item, "sealed")),
        &ItemKey::from_bytes(&[0x11; 32]).unwrap(),
    )
    .unwrap();
    assert_eq!(value_of(&opened), VALUE);
}

#[wasm_bindgen_test]
fn what_the_bindings_write_opens_with_the_plain_api() {
    let device = KeyPair::derive(&[9; 32]).unwrap();
    let mut setup = ok(VaultSetupHandle::new(
        PASSPHRASE.to_owned(),
        device.public_key(),
    ));
    let envelopes = setup.envelopes();
    assert_eq!(setup.take_recovery_text().len(), 64);
    assert!(setup.take_recovery_text().is_empty(), "shown once");
    let mut vault = ok(setup.take_vault());
    assert!(setup.take_vault().is_err());
    let public = bma_vault::UvkPublic {
        hpke: vault.hpke_public().try_into().unwrap(),
        signing: vault.signing_public().try_into().unwrap(),
    };

    // One helper attested by this vault, one row the cloud planted.
    let helper = KeyPair::derive(&[8; 32]).unwrap();
    let planted = KeyPair::derive(&[7; 32]).unwrap();
    let signature = ok(vault.attest(ORG, ITEM, "helper", helper.public_key(), &[], 5));
    let row = |key: &[u8], signature: &[u8]| {
        format!(
            r#"{{"kind":"helper","public_key":"{}","added_at":5,"signer":"{}","signature":"{}"}}"#,
            hex(key),
            hex(&public.signing),
            hex(signature)
        )
    };
    let rows = format!(
        "[{},{}]",
        row(helper.public_key(), &signature),
        row(planted.public_key(), &signature)
    );
    let written = ok(vault.write_value(
        ORG,
        ITEM,
        1,
        VALUE.to_vec(),
        vec!["api.example.com".into()],
        vec![443],
        false,
        None,
        r#"{"type":"bearer"}"#,
        vec!["prod".into()],
        common::USER,
        1_893_456_000,
        &rows,
    ));
    assert_eq!(written.accepted(), [0]);
    assert_eq!(
        (written.skipped(), written.reasons()),
        (vec![1], vec!["bad_signature".to_owned()])
    );
    let wraps = written.wraps();
    assert_eq!(wraps.len(), 1, "one wrap per accepted row");

    let home = address(ORG, ITEM, 1);
    let mut writers = TrustedSigners::new();
    writers.trust(public.signing);
    verify_version(
        &home,
        &written.ciphertext(),
        &written.signer().try_into().unwrap(),
        &written.signature(),
        &writers,
    )
    .unwrap();
    let key = unwrap_item_key(&home, &wraps[0].bytes(), &helper).unwrap();
    assert_eq!(
        value_of(&open_item(&home, &written.ciphertext(), &key).unwrap()),
        VALUE
    );

    let uvk = open_passphrase(&envelopes[0].bytes(), PASSPHRASE, &public).unwrap();
    let own = unwrap_item_key(&home, &written.own_wrap(), uvk.decapsulator()).unwrap();
    let rewrapped = ok(vault.rewrap(ORG, ITEM, 1, &written.own_wrap(), &rows));
    assert_eq!(rewrapped.accepted(), [0]);
    let again = unwrap_item_key(&home, &rewrapped.wraps()[0].bytes(), &helper).unwrap();
    assert_eq!(
        value_of(&open_item(&home, &written.ciphertext(), &again).unwrap()),
        value_of(&open_item(&home, &written.ciphertext(), &own).unwrap())
    );
    // Revoked on this device: the old row the cloud still serves is skipped.
    ok(vault.revoke(helper.public_key()));
    let after = ok(vault.rewrap(ORG, ITEM, 1, &written.own_wrap(), &rows));
    assert!(after.accepted().is_empty());
    assert_eq!(after.reasons(), ["revoked", "bad_signature"]);
}
