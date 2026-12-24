//! Which plain fields of a sealed form the canonical request shows: what a rule reads and what a
//! placeholder was filled with, never a sealed one, and nothing on a call that uses none.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use bma_broker::inject_plan::Fields;
use bma_broker::{BoundUrl, SecretBytes};
use bma_exec::form::{Filled, admit_plain, fill};
use bma_exec::wire::canonical_http;
use bma_resolve::ResolvedForm;
use bytes::Bytes;
use http::Method;
use serde_json::{Value, json};

const TENANT_RULE: &str = r#"[
    {"kind":"header","name":"x-tenant","template":"{{tenant}}"},
    {"kind":"basic","username":"user","password":"password"}
]"#;
const KEY_RULE: &str = r#"[{"kind":"basic","username":"user","password":"password"}]"#;

/// A form with `password` and `user` sealed, and the plain fields `tenant` and `note`.
fn form(rules: &str, password: &str, row: &[(&str, &str)]) -> ResolvedForm {
    let mut fields = Fields::new();
    for (name, value) in [("password", password), ("user", "sealed-user-name")] {
        let value = SecretBytes::new(value.as_bytes().to_vec());
        fields.insert_sealed(name, value).unwrap();
    }
    let mut form = ResolvedForm {
        fields,
        rules: serde_json::from_str(rules).unwrap(),
        plain_names: vec!["note".to_owned(), "tenant".to_owned()],
    };
    let owned = |(name, value): &(&str, &str)| ((*name).to_owned(), (*value).to_owned());
    let row: BTreeMap<String, String> = row.iter().map(owned).collect();
    admit_plain(&mut form, &row).unwrap();
    form
}

fn filled(form: &ResolvedForm, headers: &[(&str, &str)], body: &'static str) -> Filled {
    let url = BoundUrl::parse("https://api.example.com/v1/items").unwrap();
    let headers = headers
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    let body = Bytes::from_static(body.as_bytes());
    fill(form, &Method::POST, url, headers, body).unwrap()
}

/// The canonical text and hash of `filled`, as the executor builds them.
fn canonical(filled: Filled) -> (Value, String) {
    let request = json!({
        "v": 1, "id": "01000000000000000000000001",
        "org": "0b9f3a52-6c1d-4e0f-8a7b-1c2d3e4f5a6b",
        "project": { "id": "0192f0c0-2222-7000-8000-000000000002", "ref": "acme/web" },
        "actor": { "person": null, "agent": "0192f0c0-4444-7000-8000-000000000004",
            "client": null, "run": null, "token_kind": "agent" },
        "connection": { "id": "0192f0c0-3333-7000-8000-000000000003", "kind": "http",
            "hosts": [] },
        "request": null, "nonce": "AAECAwQFBgcICQoLDA0ODw", "exp": 1_893_456_000_u64
    });
    let request = bma_exec::parse(&serde_json::to_vec(&request).unwrap()).unwrap();
    let reserved = ["authorization".to_owned(), "x-tenant".to_owned()];
    let Filled {
        url,
        headers,
        body,
        fields,
    } = filled;
    let (canonical, hash) = canonical_http(
        &request,
        &Method::POST,
        &url,
        &headers,
        &reserved,
        &body,
        fields,
    )
    .unwrap();
    let text = canonical.canonical_text().unwrap();
    for sealed in ["sealed-user-name", "password", "short-words", "\"user\""] {
        assert!(!text.contains(sealed), "{sealed} is in {text}");
    }
    (serde_json::from_str(&text).unwrap(), hash)
}

#[test]
fn a_field_a_rule_reads_is_shown_and_another_value_is_another_hash() {
    let call = |tenant: &str| {
        let form = form(TENANT_RULE, "short-words", &[("tenant", tenant)]);
        canonical(filled(&form, &[], "{}"))
    };
    let (acme, hash) = call("acme");
    assert_eq!(acme["fields"], json!({ "tenant": "acme" }));
    assert_ne!(hash, call("globex").1);
    assert_eq!(hash, call("acme").1);
}

#[test]
fn a_field_a_placeholder_was_filled_with_is_shown_wherever_it_went() {
    let form = form(KEY_RULE, "short-words", &[("note", "n-1"), ("tenant", "t")]);
    // A `proxy-` header is outside the header digest: only `fields` shows this value.
    let in_header = canonical(filled(&form, &[("proxy-note", "{{note}}")], "{}")).0;
    assert_eq!(in_header["fields"], json!({ "note": "n-1" }));
    let headers = [("content-type", "application/json")];
    let in_body = canonical(filled(&form, &headers, r#"{"a":"{{tenant}}"}"#)).0;
    assert_eq!(in_body["fields"], json!({ "tenant": "t" }));
}

#[test]
fn a_call_that_uses_no_plain_field_keeps_its_text_and_hash() {
    let bare = form(KEY_RULE, "short-words", &[]);
    let (text, hash) = canonical(filled(&bare, &[], "{}"));
    assert!(text.get("fields").is_none(), "{text}");
    // A value nothing reads is not sent and does not change the request; neither does another
    // sealed value, of another length.
    let row = [("note", "n-1"), ("tenant", "acme")];
    let unread = form(KEY_RULE, "a-longer-row-of-made-up-words", &row);
    assert_eq!(canonical(filled(&unread, &[], "{}")), (text, hash));
}
