//! `vectors/canonical-form.json`: the `form` member of a canonical request, which names the item
//! version a call's rules are read from and the plain values it uses. The file is this
//! repository's own and the application copies it by hash, so every implementation writes the
//! same bytes.
//!
//! `cargo test -p bma-canon --test form_vectors -- --ignored` rewrites the file after a
//! deliberate change; then `bin/vectors --pin-canonical-form`. A published vector never changes:
//! a new rule adds names.

#![cfg(test)]

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use bma_canon::{
    CanonicalRequest, FormCall, MAX_FIELD_NAME, MAX_FIELD_VALUE, MAX_FIELDS, RequestContext,
    http_request, sql_request,
};
use bma_types::Code;
use common::{context, post};
use serde_json::{Value, json};

const URL: &str = "https://api.example.com/v1/items";
const ITEM: &str = "0192f0c0-5555-7000-8000-000000000005";

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/canonical-form.json")
}

fn file() -> Value {
    serde_json::from_str(&fs::read_to_string(path()).unwrap()).unwrap()
}

fn form(version: u64, fields: &[(&str, &str)]) -> FormCall {
    let owned = |(name, value): &(&str, &str)| ((*name).to_owned(), (*value).to_owned());
    FormCall {
        item: ITEM.to_owned(),
        version,
        fields: fields.iter().map(owned).collect(),
    }
}

fn with(form: FormCall) -> RequestContext {
    RequestContext {
        form: Some(form),
        ..context()
    }
}

fn posting(form: FormCall) -> CanonicalRequest {
    http_request(&with(form), "POST", URL, &[], b"{}").unwrap()
}

fn accepted() -> Vec<(&'static str, CanonicalRequest)> {
    let other = "0192f0c0-6666-7000-8000-000000000006";
    let longest_name = "n".repeat(MAX_FIELD_NAME);
    let (longest, two_byte) = ("a".repeat(MAX_FIELD_VALUE), "é".repeat(MAX_FIELD_VALUE / 2));
    let names: Vec<String> = (0..MAX_FIELDS).map(|n| format!("field_{n}")).collect();
    let most: Vec<(&str, &str)> = names.iter().map(|name| (name.as_str(), "x")).collect();
    let login = with(form(1, &[("database", "app"), ("username", "tenant_a")]));
    let database = "postgres://db.example.com:5432/app";
    let one = |value: &str| posting(form(1, &[("tenant", value)]));
    vec![
        ("no-form-is-no-member", post(URL, &[], b"{}")),
        ("a-form-that-uses-no-plain-field", posting(form(1, &[]))),
        ("a-tenant", one("acme")),
        ("another-tenant", one("globex")),
        ("another-version", posting(form(2, &[("tenant", "acme")]))),
        (
            "the-last-version",
            posting(form(9_007_199_254_740_991, &[])),
        ),
        (
            "another-item",
            posting(FormCall {
                item: other.to_owned(),
                ..form(1, &[("tenant", "acme")])
            }),
        ),
        (
            "a-database-login",
            sql_request(&login, database, "DROP TABLE accounts", &[]).unwrap(),
        ),
        (
            "names-sorted-by-code-unit",
            posting(form(
                1,
                &[("a_b", "3"), ("ab", "4"), ("a", "1"), ("a1", "2")],
            )),
        ),
        ("an-empty-value", one("")),
        ("spaces-are-kept", one(" acme ")),
        ("escapes", one("\"\\/")),
        ("beyond-the-basic-plane", one("Zürich 😀")),
        ("composed", one("caf\u{e9}")),
        ("decomposed-is-another-value", one("cafe\u{301}")),
        (
            "the-longest-name",
            posting(form(1, &[(&longest_name, "x")])),
        ),
        ("the-longest-value", one(&longest)),
        ("the-longest-value-in-bytes", one(&two_byte)),
        ("the-most-fields", posting(form(1, &most))),
    ]
}

/// The text of the tenant request with `member` in place of its `form`.
fn text_with(member: &str) -> String {
    let text = posting(form(1, &[("tenant", "acme")]))
        .canonical_text()
        .unwrap();
    let ours = format!(r#"{{"fields":{{"tenant":"acme"}},"item":"{ITEM}","version":1}}"#);
    assert!(text.contains(&ours), "{text}");
    text.replace(&ours, member)
}

/// A `form` member with one of its three members replaced by `value`, JSON text.
fn member(name: &str, value: &str) -> String {
    let own = |own: &str, text: String| if own == name { value.to_owned() } else { text };
    let fields = own("fields", r#"{"tenant":"acme"}"#.to_owned());
    let item = own("item", format!("\"{ITEM}\""));
    let version = own("version", "1".to_owned());
    text_with(&format!(
        r#"{{"fields":{fields},"item":{item},"version":{version}}}"#
    ))
}

fn refused() -> Vec<(&'static str, String)> {
    let one = |name: &str, value: Value| member("fields", &json!({ name: value }).to_string());
    let many: BTreeMap<String, &str> = (0..=MAX_FIELDS).map(|n| (format!("f{n}"), "x")).collect();
    vec![
        ("null", text_with("null")),
        ("an-empty-object", text_with("{}")),
        ("an-array", text_with("[]")),
        (
            "no-version",
            text_with(&format!(r#"{{"fields":{{}},"item":"{ITEM}"}}"#)),
        ),
        (
            "an-extra-key",
            text_with(&format!(
                r#"{{"fields":{{}},"item":"{ITEM}","note":"x","version":1}}"#
            )),
        ),
        (
            "an-uppercase-item",
            member(
                "item",
                &format!("\"{}\"", ITEM.to_uppercase().replace('5', "A")),
            ),
        ),
        ("version-zero", member("version", "0")),
        ("a-fraction-of-a-version", member("version", "1.5")),
        ("a-version-as-text", member("version", "\"1\"")),
        ("a-version-too-large", member("version", "9007199254740992")),
        ("fields-null", member("fields", "null")),
        (
            "fields-as-pairs",
            member("fields", r#"[["tenant","acme"]]"#),
        ),
        (
            "too-many-fields",
            member("fields", &json!(many).to_string()),
        ),
        ("an-uppercase-name", one("Tenant", json!("acme"))),
        ("a-name-with-a-dash", one("tenant-id", json!("acme"))),
        ("a-name-that-starts-with-a-digit", one("1st", json!("acme"))),
        ("an-empty-name", one("", json!("acme"))),
        ("a-prototype-name", one("__proto__", json!("acme"))),
        (
            "a-name-too-long",
            one(&"n".repeat(MAX_FIELD_NAME + 1), json!("acme")),
        ),
        ("a-number", one("tenant", json!(7))),
        ("a-null-value", one("tenant", Value::Null)),
        ("a-nested-object", one("tenant", json!({ "id": "acme" }))),
        (
            "a-value-too-long",
            one("tenant", json!("a".repeat(MAX_FIELD_VALUE + 1))),
        ),
        (
            "a-value-too-long-in-bytes",
            one("tenant", json!("é".repeat(MAX_FIELD_VALUE / 2) + "a")),
        ),
        ("a-nul", one("tenant", json!("acme\0other"))),
        ("a-line-break", one("tenant", json!("acme\nother"))),
        ("a-delete-character", one("tenant", json!("acme\u{7f}"))),
        ("a-c1-control", one("tenant", json!("acme\u{85}"))),
        (
            "a-lone-surrogate",
            member("fields", r#"{"tenant":"\ud83d"}"#),
        ),
        (
            "a-name-twice",
            member("fields", r#"{"tenant":"acme","tenant":"globex"}"#),
        ),
    ]
}

fn built() -> Value {
    let requests: Vec<Value> = accepted()
        .into_iter()
        .map(|(name, request)| {
            let canonical = request.canonical_text().unwrap();
            let object: Value = serde_json::from_str(&canonical).unwrap();
            json!({
                "name": name, "request": object, "canonical": canonical,
                "sha256": request.hash().unwrap().to_hex(),
            })
        })
        .collect();
    let rejects: Vec<Value> = refused()
        .into_iter()
        .map(|(name, text)| {
            let fault = CanonicalRequest::from_json_text(&text).expect_err(name);
            assert_eq!(fault.code(), Code::CanonicalInvalid, "{name}");
            // As text: one of them no JSON reader hands over, and one it would silently repair.
            json!({
                "name": name, "request_json": text,
                "field": fault.field(), "reason": fault.reason(),
            })
        })
        .collect();
    json!({ "schema": 1, "requests": requests, "rejects": rejects })
}

#[test]
#[ignore = "writes vectors/canonical-form.json"]
fn write_the_vectors() {
    let text = serde_json::to_string_pretty(&built()).unwrap();
    fs::write(path(), text + "\n").unwrap();
}

#[test]
fn the_file_is_what_this_crate_answers() {
    let (file, built) = (file(), built());
    for group in ["requests", "rejects"] {
        let (theirs, ours) = (file[group].as_array(), built[group].as_array());
        let (theirs, ours) = (theirs.unwrap(), ours.unwrap());
        assert_eq!(theirs.len(), ours.len(), "{group}");
        for (theirs, ours) in theirs.iter().zip(ours) {
            assert_eq!(theirs, ours, "{group}: {}", ours["name"]);
        }
    }
}

#[test]
fn every_request_reads_back_and_shows_the_form_as_text() {
    for vector in file()["requests"].as_array().unwrap() {
        let text = vector["canonical"].as_str().unwrap();
        let request = CanonicalRequest::from_json_text(text).unwrap();
        assert_eq!(request.canonical_text().unwrap(), text);
        assert_eq!(request.hash().unwrap().to_hex(), vector["sha256"]);
        // What an approver reads: the version, the names and the values themselves.
        let shown: Value = serde_json::from_str(text).unwrap();
        match &request.form {
            None => assert!(shown.get("form").is_none()),
            Some(form) => {
                assert_eq!(shown["form"]["version"], form.version);
                assert_eq!(shown["form"]["fields"], json!(form.fields));
            }
        }
    }
}

#[test]
fn every_vector_and_a_renamed_field_have_a_hash_of_their_own() {
    let vectors = accepted();
    let mut hashes: Vec<String> = vectors
        .iter()
        .map(|(_, request)| request.hash().unwrap().to_hex())
        .collect();
    let renamed = posting(form(1, &[("tenant_id", "acme")]));
    hashes.push(renamed.hash().unwrap().to_hex());
    hashes.sort_unstable();
    hashes.dedup();
    assert_eq!(hashes.len(), vectors.len() + 1);
}

#[test]
fn a_builder_refuses_what_a_reader_refuses() {
    let long = "a".repeat(MAX_FIELD_VALUE + 1);
    for bad in [
        form(0, &[]),
        form(9_007_199_254_740_992, &[]),
        form(1, &[("Tenant", "x")]),
        form(1, &[("tenant", "acme\0other")]),
        form(1, &[("tenant", &long)]),
    ] {
        let fault = http_request(&with(bad), "POST", URL, &[], b"{}").unwrap_err();
        assert_eq!(fault.field(), "form");
        assert!(!fault.to_string().contains("acme"));
    }
}
