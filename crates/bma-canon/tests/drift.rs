//! A change to anything the request sends changes the hash; a change to nothing it sends does
//! not.

#![cfg(test)]

mod common;

use bma_canon::{RequestContext, RequestHash, http_request, list_hash};
use common::{context, post};

const URL: &str = "https://api.example.com/v1/items";
const BODY: &[u8] = br#"{"name":"widget","qty":2}"#;

fn hash_of(headers: &[(&str, &str)], body: &[u8]) -> RequestHash {
    post(URL, headers, body).hash().unwrap()
}

#[test]
fn the_reference_request_has_a_fixed_hash() {
    // Pins this file's base request, so every inequality below is against a real value.
    let request = post(URL, &[("content-type", "application/json")], BODY);
    assert_eq!(request.method, "POST");
    assert_eq!(request.body_sha256.len(), 64);
    let text = request.canonical_text().unwrap();
    assert!(text.starts_with(r#"{"actor":"user:0192f0c0-4444-7000-8000-000000000004","#));
    assert!(text.ends_with(r#""url":"https://api.example.com/v1/items","v":1}"#));
}

#[test]
fn one_body_byte_changes_the_hash() {
    let changed = br#"{"name":"widget","qty":3}"#;
    assert_ne!(hash_of(&[], BODY), hash_of(&[], changed));
}

#[test]
fn one_header_value_changes_the_hash() {
    let first = hash_of(&[("x-trace-id", "abc")], BODY);
    assert_ne!(first, hash_of(&[("x-trace-id", "abd")], BODY));
    // Surrounding spaces and tabs are not part of the value.
    assert_eq!(first, hash_of(&[("X-Trace-ID", " abc\t")], BODY));
}

#[test]
fn host_case_is_refused_not_folded() {
    let fault = http_request(
        &context(),
        "POST",
        "https://API.example.com/v1/items",
        &[],
        BODY,
    )
    .unwrap_err();
    assert_eq!((fault.field(), fault.reason()), ("url", "uppercase host"));
    let other_host = post("https://api2.example.com/v1/items", &[], BODY)
        .hash()
        .unwrap();
    assert_ne!(other_host, hash_of(&[], BODY));
}

#[test]
fn the_nonce_changes_the_hash() {
    let fresh = RequestContext {
        nonce: "AAECAwQFBgcICQoLDA0OAA".to_owned(),
        ..context()
    };
    let other = http_request(&fresh, "POST", URL, &[], BODY)
        .unwrap()
        .hash()
        .unwrap();
    assert_ne!(other, hash_of(&[], BODY));
}

#[test]
fn reordering_different_header_names_does_not_change_the_hash() {
    let first = hash_of(
        &[("x-b", "2"), ("accept", "application/json"), ("x-a", "1")],
        BODY,
    );
    let second = hash_of(
        &[("x-a", "1"), ("x-b", "2"), ("accept", "application/json")],
        BODY,
    );
    assert_eq!(first, second);
}

#[test]
fn reordering_values_of_one_repeated_name_changes_the_hash() {
    let first = hash_of(
        &[("accept", "text/html"), ("accept", "application/json")],
        BODY,
    );
    let second = hash_of(
        &[("accept", "application/json"), ("accept", "text/html")],
        BODY,
    );
    assert_ne!(first, second);
}

#[test]
fn excluded_and_injected_headers_never_reach_the_hash() {
    let bare = hash_of(&[("accept", "*/*")], BODY);
    let with_transport = hash_of(
        &[
            ("Authorization", "Bearer never-hashed"),
            ("accept", "*/*"),
            ("Cookie", "a=b"),
            ("Proxy-Authorization", "never-hashed"),
            ("proxy-anything", "x"),
            ("Host", "api.example.com"),
            ("User-Agent", "agent"),
        ],
        BODY,
    );
    assert_eq!(bare, with_transport);
}

#[test]
fn the_item_list_hash_follows_item_order() {
    let one = hash_of(&[], b"1");
    let two = hash_of(&[], b"2");
    assert_ne!(list_hash(&[one, two]), list_hash(&[two, one]));
    assert_ne!(list_hash(&[one]), list_hash(&[one, one]));
    // SHA-256 of `["<hex>"]`, the JCS of the array of lowercase hex hashes.
    let expected = RequestHash::of(format!("[\"{}\"]", one.to_hex()).as_bytes());
    assert_eq!(list_hash(&[one]), expected);
    assert_eq!(
        list_hash(&[]).to_hex(),
        "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"
    );
}
