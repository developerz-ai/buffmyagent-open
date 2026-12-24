//! `vectors/canonical-fields.json`: the `fields` member of a canonical request, the plain values
//! of a connection an approval covers. The file is this repository's own and the application
//! copies it by hash, so every implementation writes the same bytes.
//!
//! `cargo test -p bma-canon --test fields_vectors -- --ignored` rewrites the file after a
//! deliberate change; then `bin/vectors --pin-fields`. A published vector never changes: a new
//! rule adds names.

#![cfg(test)]

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use bma_canon::{
    CanonicalRequest, MAX_FIELD_NAME, MAX_FIELD_VALUE, MAX_FIELDS, RequestContext, http_request,
    sql_request,
};
use bma_types::Code;
use common::{context, post};
use serde_json::{Value, json};

const URL: &str = "https://api.example.com/v1/items";

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/canonical-fields.json")
}

fn file() -> Value {
    serde_json::from_str(&fs::read_to_string(path()).unwrap()).unwrap()
}

fn with(fields: &[(&str, &str)]) -> RequestContext {
    let owned = |(name, value): &(&str, &str)| ((*name).to_owned(), (*value).to_owned());
    RequestContext {
        fields: fields.iter().map(owned).collect(),
        ..context()
    }
}

fn posting(fields: &[(&str, &str)]) -> CanonicalRequest {
    http_request(&with(fields), "POST", URL, &[], b"{}").unwrap()
}

fn accepted() -> Vec<(&'static str, CanonicalRequest)> {
    let longest_name = "n".repeat(MAX_FIELD_NAME);
    let (longest, two_byte) = ("a".repeat(MAX_FIELD_VALUE), "é".repeat(MAX_FIELD_VALUE / 2));
    let names: Vec<String> = (0..MAX_FIELDS).map(|n| format!("field_{n}")).collect();
    let most: Vec<(&str, &str)> = names.iter().map(|name| (name.as_str(), "x")).collect();
    let login = with(&[("database", "app"), ("username", "tenant_a")]);
    let database = "postgres://db.example.com:5432/app";
    vec![
        ("no-fields-is-no-member", post(URL, &[], b"{}")),
        ("a-tenant", posting(&[("tenant", "acme")])),
        ("another-tenant", posting(&[("tenant", "globex")])),
        (
            "a-database-login",
            sql_request(&login, database, "DROP TABLE accounts", &[]).unwrap(),
        ),
        (
            "names-sorted-by-code-unit",
            posting(&[("a_b", "3"), ("ab", "4"), ("a", "1"), ("a1", "2")]),
        ),
        ("an-empty-value", posting(&[("tenant", "")])),
        ("spaces-are-kept", posting(&[("tenant", " acme ")])),
        (
            "escapes",
            posting(&[("note", "\"\\/\u{8}\t\n\u{c}\r\u{1}\u{7f}")]),
        ),
        (
            "beyond-the-basic-plane",
            posting(&[("tenant", "Zürich 😀")]),
        ),
        ("composed", posting(&[("tenant", "caf\u{e9}")])),
        (
            "decomposed-is-another-value",
            posting(&[("tenant", "cafe\u{301}")]),
        ),
        ("the-longest-name", posting(&[(&longest_name, "x")])),
        ("the-longest-value", posting(&[("tenant", &longest)])),
        (
            "the-longest-value-in-bytes",
            posting(&[("tenant", &two_byte)]),
        ),
        ("the-most-fields", posting(&most)),
    ]
}

/// The text of the tenant request with `member` in place of its `fields`.
fn text_with(member: &str) -> String {
    let text = posting(&[("tenant", "acme")]).canonical_text().unwrap();
    let edited = text.replace(r#"{"tenant":"acme"}"#, member);
    assert_ne!(text, edited);
    edited
}

fn refused() -> Vec<(&'static str, String)> {
    let one = |name: &str, value: Value| text_with(&json!({ name: value }).to_string());
    let many: BTreeMap<String, &str> = (0..=MAX_FIELDS).map(|n| (format!("f{n}"), "x")).collect();
    vec![
        ("an-empty-object", text_with("{}")),
        ("null", text_with("null")),
        ("an-array", text_with(r#"[["tenant","acme"]]"#)),
        ("text", text_with(r#""acme""#)),
        ("too-many", text_with(&json!(many).to_string())),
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
        ("a-lone-surrogate", text_with(r#"{"tenant":"\ud83d"}"#)),
        (
            "a-name-twice",
            text_with(r#"{"tenant":"acme","tenant":"globex"}"#),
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
#[ignore = "writes vectors/canonical-fields.json"]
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
fn every_request_reads_back_and_shows_its_fields_as_text() {
    for vector in file()["requests"].as_array().unwrap() {
        let text = vector["canonical"].as_str().unwrap();
        let request = CanonicalRequest::from_json_text(text).unwrap();
        assert_eq!(request.canonical_text().unwrap(), text);
        assert_eq!(request.hash().unwrap().to_hex(), vector["sha256"]);
        // What an approver reads: the names and values themselves.
        let shown: Value = serde_json::from_str(text).unwrap();
        let fields = serde_json::to_value(&request.fields).unwrap();
        assert_eq!(shown["fields"].is_null(), request.fields.is_empty());
        if !request.fields.is_empty() {
            assert_eq!(shown["fields"], fields);
        }
    }
}

#[test]
fn a_changed_name_or_value_or_a_missing_field_is_another_hash() {
    let vectors = accepted();
    let mut hashes: Vec<String> = vectors
        .iter()
        .map(|(_, request)| request.hash().unwrap().to_hex())
        .collect();
    hashes.push(posting(&[("tenant_id", "acme")]).hash().unwrap().to_hex());
    hashes.sort_unstable();
    hashes.dedup();
    assert_eq!(hashes.len(), vectors.len() + 1);
}

#[test]
fn a_builder_refuses_what_a_reader_refuses() {
    for (name, value) in [
        ("Tenant", "x"),
        ("tenant", &*"a".repeat(MAX_FIELD_VALUE + 1)),
    ] {
        let fault = http_request(&with(&[(name, value)]), "POST", URL, &[], b"{}").unwrap_err();
        assert_eq!(fault.field(), "fields");
        assert!(!fault.to_string().contains("Tenant"));
    }
}
