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

/// The page's spec for a form entry: everything that is not secret.
fn form_spec(link: &str, form: &str) -> String {
    format!(
        r#"{{"org":"{ORG}","secret":"{ITEM}","version":3,"request":null,"link":{link},
            "form":{form},
            "inject":[{{"kind":"header","name":"x-api-key","template":"{{{{api_key}}}}"}}],
            "hosts":["api.example.com"],"ports":[443],"allow_private":false,"database":null,
            "tags":[],"signed_gates":null,"extension_keys_sha256":[],
            "entered_by":"{USER}","entered_at":{NOW}}}"#
    )
}

const KEY_FIELD: &str = r#"{"name":"api_key","label":"API key","type":"token"}"#;
const PASS_FIELD: &str = r#"{"name":"password","label":"Password","type":"password"}"#;

#[wasm_bindgen_test]
fn managed_wasm_form_entry_opens_natively_and_only_with_its_link() {
    use bma_vault::managed::{EntryLink, ManagedContent, open_linked_entry};
    use bma_vault::wasm_form::FormEntry;
    let wire = root().sign(certificate()).unwrap().to_json_text().unwrap();
    let mut entry = FormEntry::new();
    assert!(entry.add("api_key", VALUE.to_vec()).is_ok());
    let spec = form_spec(r#""link-0001""#, &format!("[{KEY_FIELD}]"));
    let sealed = entry
        .seal(&wire, &root().public_key(), NOW, &spec)
        .ok()
        .unwrap();
    let from = EntryLink {
        link: "link-0001".into(),
        request: None,
    };
    let info = info(here(), KEY_ID);
    let opened = open_linked_entry(&entry_key(), (&info, Some(&from)), &sealed).unwrap();
    let ManagedContent::Fields(fields) = &opened.content else {
        panic!("a form");
    };
    assert_eq!(fields.value("api_key").unwrap().expose(), VALUE);
    assert_eq!(fields.names(), ["api_key"]);
    // Without its link the entry does not open.
    assert!(open_entry(&entry_key(), &info, &sealed).is_err());
}

#[wasm_bindgen_test]
fn managed_wasm_form_refuses_a_forced_field_that_was_not_added() {
    use bma_vault::wasm_form::FormEntry;
    let wire = root().sign(certificate()).unwrap().to_json_text().unwrap();
    let seal = |with_password: bool, form: &str| {
        let mut entry = FormEntry::new();
        assert!(entry.add("api_key", VALUE.to_vec()).is_ok());
        if with_password {
            assert!(entry.add("password", VALUE.to_vec()).is_ok());
        }
        let spec = form_spec("null", form);
        entry.seal(&wire, &root().public_key(), NOW, &spec).is_ok()
    };
    let both = format!("[{KEY_FIELD},{PASS_FIELD}]");
    assert!(seal(true, &both));
    assert!(
        !seal(false, &both),
        "a password field left out of the sealed set"
    );
    // A sealed field the form does not list, a short value, a name added twice.
    assert!(!seal(true, &format!("[{KEY_FIELD}]")));
    let mut entry = FormEntry::new();
    assert!(entry.add("api_key", b"abc".to_vec()).is_err());
    assert!(entry.add("api_key", VALUE.to_vec()).is_ok());
    assert!(entry.add("api_key", VALUE.to_vec()).is_err());
}

#[wasm_bindgen_test]
fn managed_wasm_check_form_says_what_to_change_before_anyone_types() {
    use bma_vault::wasm_form::check_form;
    let asked = |label: &str, kind: &str, visibility: &str| {
        let form = format!(
            r#"[{{"name":"project","label":"{label}","type":"{kind}","visibility":"{visibility}"}}]"#
        );
        check_form(&form).ok().unwrap()
    };
    let cause = asked("Project key", "text", "agent").unwrap();
    assert!(cause.contains("field project ") && cause.contains("rename it"));
    assert_eq!(asked("Project key", "text", "secret"), None);
    assert_eq!(asked("Key type", "select", "agent"), None);
    assert_eq!(asked("Project code", "text", "agent"), None);
    for unread in ["", "{}", r#"[{"name":"a"}]"#] {
        assert!(check_form(unread).is_err(), "{unread}");
    }
    assert!(check_form("[]").ok().unwrap().is_some());
}
