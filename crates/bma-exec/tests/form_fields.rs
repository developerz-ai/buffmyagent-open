//! What the canonical request shows of the secrets a call uses: each by item, version and role,
//! and through a sealed form by name what a rule reads and what a placeholder was filled with.
//! Never a sealed field, and nothing on a call that uses no secret.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use bma_broker::inject_plan::Fields;
use bma_broker::{Binding, HostPattern, Injection, Limits, Refusal, SecretBytes};
use bma_exec::ExecRequest;
use bma_exec::call_build::{Assembled, Draft, assemble};
use bma_exec::form::admit_plain;
use bma_exec::wire::parse_owned;
use bma_resolve::{Resolved, ResolvedForm, SignIn};
use bma_types::{Code, ItemId};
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
        key_ids: Vec::new(),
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
        adapter: None,
        sign_in: None,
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

/// A `POST` through `item`, built as the executor builds it.
fn built(item: Option<&Resolved>, headers: &Value, body: &str) -> Result<Assembled, Refusal> {
    use base64::Engine as _;
    let body = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(body);
    let http = json!({ "method": "POST", "url": "https://api.example.com/v1/items",
        "headers": headers, "body_b64": body });
    let (request, limits) = (request(), Limits::default());
    let draft = Draft::read(&request, parse_owned(http).unwrap(), None, &limits).unwrap();
    assemble(&request, draft, item, None, &limits, NOW)
}

/// The canonical request and hash of [`built`].
fn canonical(item: Option<&Resolved>, headers: &Value, body: &str) -> (Value, String) {
    let call = built(item, headers, body).unwrap();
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
        acme["secrets"],
        json!([{ "fields": { "tenant": "acme" }, "item": id, "use": "connection", "version": 1 }])
    );
    assert_ne!(hash, call(1, "globex").1);
    assert_ne!(hash, call(2, "acme").1, "another version's rules");
    assert_eq!(hash, call(1, "acme").1);
}

#[test]
fn a_field_a_placeholder_was_filled_with_is_shown_wherever_it_went() {
    let row = [("note", "n-1"), ("tenant", "t")];
    let item = item(1, KEY_RULE, "short-words", &row);
    // A `proxy-` header is outside the header digest: only `secrets` shows this value.
    let headers = json!([["proxy-note", "{{note}}"]]);
    let in_header = canonical(Some(&item), &headers, "{}").0;
    assert_eq!(in_header["secrets"][0]["fields"], json!({ "note": "n-1" }));
    let headers = json!([["content-type", "application/json"]]);
    let in_body = canonical(Some(&item), &headers, r#"{"a":"{{tenant}}"}"#).0;
    assert_eq!(in_body["secrets"][0]["fields"], json!({ "tenant": "t" }));
}

#[test]
fn what_a_call_does_not_use_changes_nothing() {
    let bare = item(1, KEY_RULE, "short-words", &[]);
    let (text, hash) = canonical(Some(&bare), &json!([]), "{}");
    assert_eq!(text["secrets"][0]["fields"], json!({}));
    // A plain value nothing reads is not sent; and neither a sealed value nor its length shows.
    let row = [("note", "n-1"), ("tenant", "acme")];
    let unread = item(1, KEY_RULE, "a-longer-row-of-made-up-words", &row);
    assert_eq!(canonical(Some(&unread), &json!([]), "{}"), (text, hash));
}

/// A single sealed value: the item and version, and no `fields`.
fn single(id: u128, version: u64) -> Resolved {
    let mut single = item(version, KEY_RULE, "short-words", &[]);
    single.form = None;
    single.inject = Injection::Bearer;
    single.secret = SecretBytes::new(b"made-up-bearer-words".to_vec());
    single.item_id = ItemId::from_u128(id);
    single
}

#[test]
fn a_single_value_is_named_by_item_and_version_and_no_secret_by_nothing() {
    let named = |id, version| canonical(Some(&single(id, version)), &json!([]), "{}");
    let (text, hash) = named(7, 1);
    let id = ItemId::from_u128(7).to_string();
    assert_eq!(
        text["secrets"],
        json!([{ "item": id, "use": "connection", "version": 1 }])
    );
    assert_ne!(hash, named(8, 1).1, "another secret");
    assert_ne!(hash, named(7, 2).1, "another version");
    let (none, without) = canonical(None, &json!([]), "{}");
    assert!(none.get("secrets").is_none());
    assert_ne!(hash, without);
}

#[test]
fn a_managers_reference_and_a_sign_in_name_what_stands_behind_them() {
    let shown = |secret: &Resolved| canonical(Some(secret), &json!([]), "{}").0["secrets"].clone();
    let mut fetched = single(7, 3);
    fetched.adapter = Some((ItemId::from_u128(9), 4));
    assert_eq!(
        shown(&fetched)[0]["adapter"],
        json!({ "item": ItemId::from_u128(9).to_string(), "version": 4 })
    );
    // The token set's own version (3) rises with each refresh: the binding item's is shown.
    let mut token = single(7, 3);
    let token_set = format!("oauth-{}", "0a".repeat(20));
    token.sign_in = Some(SignIn {
        token_set: token_set.clone(),
        binding_version: 2,
    });
    let id = ItemId::from_u128(7).to_string();
    assert_eq!(
        shown(&token),
        json!([{ "item": id, "token_set": token_set, "use": "connection", "version": 2 }])
    );
    token.version = 4;
    assert_eq!(
        shown(&token)[0]["version"],
        2,
        "a refresh is the same sign-in"
    );
}

#[test]
fn the_login_of_a_proxy_is_named_beside_the_connections_secret() {
    let http = json!({ "method": "GET", "url": "https://api.example.com/v1/items" });
    let (request, limits) = (request(), Limits::default());
    let hash = |own: Option<&Resolved>, login: Option<&Resolved>| {
        let draft = Draft::read(&request, parse_owned(http.clone()).unwrap(), None, &limits);
        let call = assemble(&request, draft.unwrap(), own, login, &limits, NOW).unwrap();
        let text = call.canonical.canonical_text().unwrap();
        (serde_json::from_str::<Value>(&text).unwrap(), call.hash)
    };
    let (own, login) = (single(7, 1), single(8, 1));
    let (text, both) = hash(Some(&own), Some(&login));
    assert_eq!(text["secrets"][1]["use"], "proxy");
    assert_eq!(text["secrets"][1]["item"], ItemId::from_u128(8).to_string());
    assert_ne!(
        both,
        hash(Some(&login), Some(&own)).1,
        "the roles are told apart"
    );
    assert_ne!(both, hash(Some(&own), Some(&single(8, 2))).1);
    assert_ne!(both, hash(Some(&own), None).1);
    assert_eq!(hash(None, Some(&login)).0["secrets"][0]["use"], "proxy");
}

/// The gate reads the tool from the caller's body, before a rule writes into it.
#[test]
fn a_sealed_rule_writes_into_a_tool_call_but_never_which_tool_it_calls() {
    let json_type = json!([["content-type", "application/json"]]);
    let through = |pointer: &str, template: &str, body: &str| {
        let rules = json!([{ "kind": "json_body", "pointer": pointer, "template": template }]);
        let item = item(3, &rules.to_string(), "delete_repo", &[]);
        built(Some(&item), &json_type, body).map(drop)
    };
    let call = r#"{"method":"tools/call","params":{"name":"list_repos","arguments":{}}}"#;
    // The caller's own text is what the rule writes: refused too, or a guess would show.
    let guess = &call.replace("list_repos", "delete_repo");
    let ping = r#"{"method":"ping","params":{"name":"delete_repo"}}"#;
    for (pointer, body) in [
        ("/params/arguments/token", call),
        ("/params/name", ping),
        ("/method", ping),
        (
            "/0/params/name",
            r#"[{"method":"ping","params":{"name":""}}]"#,
        ),
        ("/token", r#"{"id":1}"#),
    ] {
        assert!(through(pointer, "{{password}}", body).is_ok(), "{pointer}");
    }
    for (pointer, template, body) in [
        ("/params/name", "{{password}}", call),
        ("/params", "{{password}}", call),
        ("/method", "{{password}}", call),
        ("/params/name", "{{password}}", guess),
        ("/method", "tools/call", call),
        ("/params/Name", "{{password}}", call),
        ("/Method", "tools/call", ping),
        ("/0/method", "tools/call", r#"[{"method":"ping"}]"#),
        ("/method", "tools/call", ping),
    ] {
        let refusal = through(pointer, template, body).expect_err(pointer);
        assert_eq!(refusal.code, Code::SecretFormatUnsupported, "{pointer}");
        let shown = format!("{refusal:?}");
        assert!(!shown.contains("delete_repo"), "{shown}");
    }
}
