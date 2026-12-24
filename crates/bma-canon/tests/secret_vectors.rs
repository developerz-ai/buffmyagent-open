//! `vectors/canonical-secrets.json`: the `secrets` member of a canonical request, which names
//! every secret a call uses and, through a sealed form, the plain values it uses. The file is this
//! repository's own and the application copies it by hash, so every implementation writes the
//! same bytes.
//!
//! `cargo test -p bma-canon --test secret_vectors -- --ignored` rewrites the file after a
//! deliberate change; then `bin/vectors --pin-canonical-secrets`. A published vector never changes:
//! a new rule adds names.

#![cfg(test)]

mod common;
mod secret_cases;

use std::fs;
use std::path::PathBuf;

use bma_canon::{CanonicalRequest, MAX_FIELD_VALUE, SecretRole, SecretUse, http_request};
use bma_types::Code;
use secret_cases::{
    ITEM, OTHER, URL, accepted, as_role, env, form, posting, refused, single, using, with,
};
use serde_json::{Value, json};

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/canonical-secrets.json")
}

fn file() -> Value {
    serde_json::from_str(&fs::read_to_string(path()).unwrap()).unwrap()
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
#[ignore = "writes vectors/canonical-secrets.json"]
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
fn every_request_reads_back_and_shows_its_secrets_as_text() {
    for vector in file()["requests"].as_array().unwrap() {
        let text = vector["canonical"].as_str().unwrap();
        let request = CanonicalRequest::from_json_text(text).unwrap();
        assert_eq!(request.canonical_text().unwrap(), text);
        assert_eq!(request.hash().unwrap().to_hex(), vector["sha256"]);
        // What an approver reads: each secret and its version, the names and the values.
        let shown: Value = serde_json::from_str(text).unwrap();
        if request.secrets.is_empty() {
            assert!(shown.get("secrets").is_none());
            continue;
        }
        let entries = shown["secrets"].as_array().unwrap();
        assert_eq!(entries.len(), request.secrets.len());
        for (entry, secret) in entries.iter().zip(&request.secrets) {
            assert_eq!(entry["item"], secret.sealed.item);
            assert_eq!(entry["version"], secret.sealed.version);
            assert_eq!(
                entry.get("fields"),
                secret.fields.as_ref().map(|f| json!(f)).as_ref()
            );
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
        SecretUse::new(env("lower"), ITEM.to_owned(), 1),
        SecretUse {
            token_set: Some("oauth-1".to_owned()),
            ..single(1)
        },
    ] {
        let fault = http_request(&with(vec![bad]), "POST", URL, &[], b"{}").unwrap_err();
        assert_eq!(fault.field(), "secrets");
        assert!(!fault.to_string().contains("acme"));
    }
}

#[test]
fn the_order_a_caller_names_them_in_does_not_matter_and_a_role_counts_once() {
    let (own, proxy) = (single(1), as_role(SecretRole::Proxy, OTHER, 3));
    let one = using(vec![own.clone(), proxy.clone()]);
    assert_eq!(one, using(vec![proxy, own.clone()]));
    let twice = http_request(&with(vec![own.clone(), own]), "POST", URL, &[], b"{}");
    assert_eq!(twice.unwrap_err().field(), "secrets");
}
