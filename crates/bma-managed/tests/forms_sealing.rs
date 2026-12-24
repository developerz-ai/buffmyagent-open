//! When the rules of a form are asked (slice 104/27): of the entry that is sealed, never of a
//! version that is opened, so a word added to the forced-secret rule binds the next form and
//! the ones people answered keep working. And a rule that writes under the name of a credential
//! reads a sealed field, wherever it writes.
#![cfg(test)]

use bma_managed::SealRequest;
use bma_managed::testing::{KEY_ID, TestField, USER, World, address, sealed_fields};
use bma_resolve::convert;
use bma_types::Code;
use bma_vault::OsRandom;
use bma_vault::hpke::{self, Decapsulator, KeyPair};
use bma_vault::managed::{
    DataKey, DkId, EntryInfo, FieldType, ManagedContent, open_entry, open_envelope, seal_envelope,
};
use serde_json::{Value, json};

fn b64(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// The plaintext of a form that keeps `label` in the open, beside a sealed key.
fn plaintext(label: &str, kind: &str, now: u64) -> Value {
    json!({
        "binding": { "allow_private": false, "hosts": ["api.example.com"], "ports": [443] },
        "entered_at": now,
        "entered_by": USER,
        "entry_nonce": b64(&[7u8; 16]),
        "extension_keys_sha256": [],
        "fields": { "api_key": b64(b"made-up-words-for-a-test") },
        "form": [
            { "label": "API key", "name": "api_key", "type": "token" },
            { "label": label, "name": "left_open", "type": kind },
        ],
        "inject": [{ "kind": "header", "name": "x-api-key", "template": "{{api_key}}" }],
        "request": null,
        "signed_gates": null,
        "tags": [],
    })
}

#[test]
fn a_form_that_was_answered_keeps_opening_and_its_plain_fields_are_taken() {
    let at = address(1, 7, 1);
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let now = world.clock.now();
    // As if each word, and each character, had been added after the form was answered.
    for (label, kind) in [
        ("Token expiry (days)", "number"),
        ("Database URL", "url"),
        ("Session cookie", "text"),
        ("\u{24b6}ccount", "text"),
    ] {
        let text = plaintext(label, kind, now).to_string();
        let refused = world.a.vault.seal(&SealRequest {
            address: at,
            key_id: KEY_ID,
            entry: &world.raw_entry(at, text.as_bytes()),
        });
        assert_eq!(
            refused.unwrap_err().code,
            Code::SecretValueInvalid,
            "{label}"
        );

        let pair = KeyPair::generate(&mut OsRandom).unwrap();
        let info = EntryInfo {
            address: at,
            key_id: KEY_ID.to_owned(),
        };
        let aad = info.to_bytes().unwrap();
        let sealed = hpke::seal(pair.public_key(), &aad, &[], text.as_bytes(), &mut OsRandom);
        let (enc, sealed) = sealed.unwrap();
        let bytes = [&[0x02, 0x01][..], &enc, &sealed].concat();
        let plain = open_entry(&pair, &info, &bytes).unwrap();
        let (key, id) = (
            DataKey::generate(&mut OsRandom).unwrap(),
            DkId::generate(&mut OsRandom).unwrap(),
        );
        let envelope = seal_envelope(&plain, &at, &key, 1, &id, &mut OsRandom).unwrap();
        let opened = open_envelope(&envelope, &at, &key).unwrap();
        let ManagedContent::Fields(fields) = opened.content else {
            panic!("a form opens as fields");
        };
        let form = convert::form(fields).unwrap();
        assert_eq!(form.plain_names, ["left_open"], "{label}");
    }
}

#[test]
fn a_rule_that_writes_under_a_credentials_name_reads_a_sealed_field() {
    let words = b"made-up-words-for-a-test";
    let usable = |rule: &str| {
        let fields: [TestField<'_>; 5] = [
            ("account", "Account", FieldType::Text, None),
            ("api_key", "API", FieldType::Token, Some(words)),
            ("is_private", "Private repository", FieldType::Switch, None),
            ("mode", "Key type", FieldType::Select, None),
            (
                "seed",
                "Setup",
                FieldType::TotpSeed,
                Some(b"MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U"),
            ),
        ];
        let read = r#"{"kind":"header","name":"x-api-key","template":"{{api_key}}"}"#;
        let code = r#"{"kind":"totp","seed":"seed","into":"code","digits":6,"period":30,"algorithm":"SHA1"}"#;
        let coded = r#"{"kind":"header","name":"x-code","template":"{{code}}"}"#;
        let rules = format!("[{read},{code},{coded},{rule}]");
        convert::check_usable(
            &sealed_fields(&fields, &rules, None).unwrap(),
            1_900_000_000,
        )
    };
    let query = |name: &str, template: &str| {
        json!({ "kind": "query", "name": name, "template": template }).to_string()
    };
    let form = |name: &str, template: &str| {
        json!({ "kind": "form_body", "name": name, "template": template }).to_string()
    };
    let body = |pointer: &str, template: &str| {
        json!({ "kind": "json_body", "pointer": pointer, "template": template }).to_string()
    };
    let header = |name: &str, template: &str| {
        json!({ "kind": "header", "name": name, "template": template }).to_string()
    };
    for typed_in_the_open in ["{{account}}", "fixed", "k-{{account}}-{{is_private}}"] {
        for rule in [
            query("access_token", typed_in_the_open),
            query("key", typed_in_the_open),
            form("client_secret", typed_in_the_open),
            body("/auth/password", typed_in_the_open),
            body("/apiKeys/0", typed_in_the_open),
            header("x-auth-token", typed_in_the_open),
        ] {
            assert_eq!(usable(&rule), Err(Code::SecretFormatUnsupported), "{rule}");
        }
    }
    for rule in [
        query("access_token", "{{api_key}}"),
        form("client_secret", "{{account}}.{{api_key}}"),
        form("otp", "{{code}}"),
        body("/auth/password", "{{api_key}}"),
        // A value a person picked is no key.
        body("/private", "{{is_private}}"),
        query("key_type", "{{mode}}"),
        // The name is no credential's.
        query("account", "{{account}}"),
        body("/credentials/username", "{{account}}"),
        body("/keyboard", "{{account}}"),
    ] {
        assert_eq!(usable(&rule), Ok(()), "{rule}");
    }
    let picked = header("x-private", "{{is_private}}");
    assert!(
        usable(&picked).is_err(),
        "a header by such a name is a credential"
    );
}
