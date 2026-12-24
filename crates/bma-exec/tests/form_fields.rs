//! What the canonical request shows of a call through a sealed form: the item version its rules
//! are read from, and by name what a rule reads and what a placeholder was filled with. Never a
//! sealed field, and nothing on a call that uses no form.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use bma_broker::inject_plan::Fields;
use bma_broker::{Binding, HostPattern, Injection, Limits, SecretBytes};
use bma_exec::ExecRequest;
use bma_exec::call_build::{Draft, assemble};
use bma_exec::form::admit_plain;
use bma_exec::wire::parse_owned;
use bma_resolve::{Resolved, ResolvedForm};
use bma_types::ItemId;
use serde_json::{Value, json};

const NOW: u64 = 1_893_455_000;
const TENANT_RULE: &str = r#"[
    {"kind":"header","name":"x-tenant","template":"{{tenant}}"},
    {"kind":"basic","username":"user","password":"password"}
]"#;
const KEY_RULE: &str = r#"[{"kind":"basic","username":"user","password":"password"}]"#;

/// Version `version` of an item: a form with `password` and `user` sealed, and the plain fields
/// `tenant` and `note` with the values of `row`.
fn item(version: u64, rules: &str, password: &str, row: &[(&str, &str)]) -> Resolved {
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
    Resolved {
        secret: SecretBytes::new(Vec::new()),
        binding: Binding::new(
            vec![HostPattern::parse("api.example.com").unwrap()],
            Vec::new(),
            false,
        ),
        database: None,
        inject: Injection::Rules,
        tags: Vec::new(),
        hosts: vec!["api.example.com".to_owned()],
        ports: Vec::new(),
        item_id: ItemId::from_u128(7),
        version,
        signed_gates: None,
        extension_keys_sha256: Vec::new(),
        answered_by: 0,
        form: Some(form),
    }
}

fn request() -> ExecRequest {
    let request = json!({
        "v": 1, "id": "01000000000000000000000001",
        "org": "0b9f3a52-6c1d-4e0f-8a7b-1c2d3e4f5a6b",
        "project": { "id": "0192f0c0-2222-7000-8000-000000000002", "ref": "acme/web" },
        "actor": { "person": null, "agent": "0192f0c0-4444-7000-8000-000000000004",
            "client": null, "run": null, "token_kind": "agent" },
        "connection": { "id": "0192f0c0-3333-7000-8000-000000000003", "kind": "http",
            "hosts": ["api.example.com"] },
        "request": null, "nonce": "AAECAwQFBgcICQoLDA0ODw", "exp": 1_893_456_000_u64
    });
    bma_exec::parse(&serde_json::to_vec(&request).unwrap()).unwrap()
}

/// The canonical request and hash of a `POST` through `item`, as the executor builds them.
fn canonical(item: Option<&Resolved>, headers: &Value, body: &str) -> (Value, String) {
    use base64::Engine as _;
    let body = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(body);
    let http = json!({ "method": "POST", "url": "https://api.example.com/v1/items",
        "headers": headers, "body_b64": body });
    let (request, limits) = (request(), Limits::default());
    let draft = Draft::read(&request, parse_owned(http).unwrap(), None, &limits).unwrap();
    let call = assemble(&request, draft, item, &limits, NOW).unwrap();
    let text = call.canonical.canonical_text().unwrap();
    for sealed in ["sealed-user-name", "password", "short-words", "\"user\""] {
        assert!(!text.contains(sealed), "{sealed} is in {text}");
    }
    (serde_json::from_str(&text).unwrap(), call.hash)
}

#[test]
fn a_field_a_rule_reads_is_shown_and_another_value_is_another_hash() {
    let call = |version, tenant: &str| {
        let item = item(version, TENANT_RULE, "short-words", &[("tenant", tenant)]);
        canonical(Some(&item), &json!([]), "{}")
    };
    let (acme, hash) = call(1, "acme");
    let id = ItemId::from_u128(7).to_string();
    assert_eq!(
        acme["form"],
        json!({ "fields": { "tenant": "acme" }, "item": id, "version": 1 })
    );
    assert_ne!(hash, call(1, "globex").1);
    assert_ne!(hash, call(2, "acme").1, "another version's rules");
    assert_eq!(hash, call(1, "acme").1);
}

#[test]
fn a_field_a_placeholder_was_filled_with_is_shown_wherever_it_went() {
    let row = [("note", "n-1"), ("tenant", "t")];
    let item = item(1, KEY_RULE, "short-words", &row);
    // A `proxy-` header is outside the header digest: only `form` shows this value.
    let headers = json!([["proxy-note", "{{note}}"]]);
    let in_header = canonical(Some(&item), &headers, "{}").0;
    assert_eq!(in_header["form"]["fields"], json!({ "note": "n-1" }));
    let headers = json!([["content-type", "application/json"]]);
    let in_body = canonical(Some(&item), &headers, r#"{"a":"{{tenant}}"}"#).0;
    assert_eq!(in_body["form"]["fields"], json!({ "tenant": "t" }));
}

#[test]
fn what_a_call_does_not_use_changes_nothing() {
    let bare = item(1, KEY_RULE, "short-words", &[]);
    let (text, hash) = canonical(Some(&bare), &json!([]), "{}");
    assert_eq!(text["form"]["fields"], json!({}));
    // A plain value nothing reads is not sent; and neither a sealed value nor its length shows.
    let row = [("note", "n-1"), ("tenant", "acme")];
    let unread = item(1, KEY_RULE, "a-longer-row-of-made-up-words", &row);
    assert_eq!(canonical(Some(&unread), &json!([]), "{}"), (text, hash));
}

#[test]
fn a_call_through_no_form_has_no_such_member() {
    let mut single = item(1, KEY_RULE, "short-words", &[]);
    single.form = None;
    single.inject = Injection::Bearer;
    single.secret = SecretBytes::new(b"made-up-bearer-words".to_vec());
    let (with_a_secret, hash) = canonical(Some(&single), &json!([]), "{}");
    assert!(with_a_secret.get("form").is_none());
    assert_eq!(canonical(None, &json!([]), "{}"), (with_a_secret, hash));
}
