//! Signed REST: a header verifies only for its key, method, path, body and window.

#![cfg(test)]

mod support;

use bma_pairing::enrol::{
    CONFIRM_PATH, Machine, POLL_PATH, START_PATH, TOKEN_PATH, start, token_mint,
};
use bma_pairing::signed::{HEADER, parse, verify};
use support::Helper;

const NOW: u64 = 1_893_455_000;
const NONCE: [u8; 16] = [1; 16];

#[test]
fn a_poll_verifies_for_its_own_bytes_only() {
    let helper = Helper::new();
    let call = helper.enrolment().poll(NOW, &NONCE);
    assert_eq!(call.path, POLL_PATH);
    let (name, value) = call.signature.clone().unwrap();
    assert_eq!(name, HEADER);
    let spki = helper.key.spki();
    assert!(verify(&spki, "POST", POLL_PATH, &call.body, &value, NOW));
    assert!(verify(
        &spki,
        "POST",
        POLL_PATH,
        &call.body,
        &value,
        NOW + 120
    ));

    let other = Helper {
        key: bma_pairing::IdentityKey::from_bytes(&[12; 32]).unwrap(),
        vault_public: vec![],
    };
    assert!(!verify(
        &other.key.spki(),
        "POST",
        POLL_PATH,
        &call.body,
        &value,
        NOW
    ));
    assert!(!verify(
        &spki,
        "POST",
        CONFIRM_PATH,
        &call.body,
        &value,
        NOW
    ));
    assert!(!verify(&spki, "PUT", POLL_PATH, &call.body, &value, NOW));
    assert!(!verify(&spki, "POST", POLL_PATH, b"{}", &value, NOW));
    assert!(!verify(
        &spki,
        "POST",
        POLL_PATH,
        &call.body,
        &value,
        NOW + 121
    ));
    assert!(!verify(
        &spki,
        "POST",
        POLL_PATH,
        &call.body,
        &value,
        NOW - 121
    ));
}

#[test]
fn a_header_has_one_spelling() {
    let helper = Helper::new();
    let (_, value) = token_mint(&helper.key, "hlp_1", NOW, &NONCE)
        .signature
        .unwrap();
    let parsed = parse(&value).unwrap();
    assert_eq!(
        (parsed.ts, parsed.key.as_str()),
        (NOW, helper.key.id().as_str())
    );
    for broken in [
        value.replacen("v1;", "v2;", 1),
        value.replacen(";ts=", ";time=", 1),
        format!("{value};extra=1"),
        value.replacen(&parsed.nonce, "AAAA", 1),
    ] {
        assert!(parse(&broken).is_none(), "{broken}");
    }
}

#[test]
fn the_calls_carry_what_the_server_reads() {
    let helper = Helper::new();
    let machine = Machine {
        platform: "linux".into(),
        arch: "x86_64".into(),
        version: "0.1.0".into(),
        name: "desk".into(),
    };
    let begin = start(
        &helper.key,
        &helper.vault_public,
        &machine,
        None,
        NOW,
        &NONCE,
    );
    // Signed by the key it carries: the server learns the helper holds it from the first call.
    let (_, value) = begin.signature.clone().unwrap();
    assert!(verify(
        &helper.key.spki(),
        "POST",
        START_PATH,
        &begin.body,
        &value,
        NOW
    ));
    let body: serde_json::Value = serde_json::from_slice(&begin.body).unwrap();
    assert_eq!(body["platform"], "linux");
    assert!(body["identity_public"].as_str().unwrap().len() > 80);
    assert!(body.get("code").is_none());
    let coded = start(
        &helper.key,
        &helper.vault_public,
        &machine,
        Some("CODE1234"),
        NOW,
        &NONCE,
    );
    let body: serde_json::Value = serde_json::from_slice(&coded.body).unwrap();
    assert_eq!(body["code"], "CODE1234");
    let mint = token_mint(&helper.key, "hlp_1", NOW, &NONCE);
    assert_eq!(
        (mint.path, String::from_utf8(mint.body).unwrap()),
        (TOKEN_PATH, r#"{"helper_id":"hlp_1"}"#.to_owned())
    );
    for call in [
        helper.enrolment().confirm(NOW, &NONCE),
        helper.enrolment().deny(NOW, &NONCE),
    ] {
        assert!(call.signature.is_some());
    }
}

#[test]
fn a_user_code_is_shown_as_two_groups_of_four() {
    let started: bma_pairing::Started = serde_json::from_value(serde_json::json!({
        "enrolment_id": "enr_1", "user_code": "ABCD2345", "verification_uri": "https://app.example.com/helpers/pair",
        "expires_in": 600, "interval": 5,
    }))
    .unwrap();
    assert_eq!(started.display_code().as_deref(), Some("ABCD-2345"));
    for bad in ["ABCD234", "ABCDI234", "abcd2345"] {
        let code = bma_pairing::Started {
            user_code: bad.to_owned(),
            ..started.clone()
        };
        assert!(code.display_code().is_none(), "{bad}");
    }
}
