//! The committed `proto/oauth.v1.schema.json` is the generated one and its hash is current, and
//! sample messages validate against it.
//!
//! `BMA_PROTO_WRITE=1 cargo test -p bma-exec --test oauth_schema` rewrites the schema and its
//! hash after a change to the types.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::PathBuf;

use bma_exec::oauth::schema;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn proto_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../proto")
}

#[test]
fn committed_schema_equals_generated_and_its_hash_is_current() {
    let schema_path = proto_dir().join("oauth.v1.schema.json");
    let hash_path = proto_dir().join("oauth.v1.schema.sha256");
    let generated = schema::render();
    if std::env::var_os("BMA_PROTO_WRITE").is_some() {
        fs::write(&schema_path, &generated).unwrap();
        let hash = hex::encode(Sha256::digest(generated.as_bytes()));
        fs::write(&hash_path, format!("{hash}\n")).unwrap();
    }
    let committed = fs::read_to_string(&schema_path).unwrap();
    assert!(
        committed == generated,
        "proto/oauth.v1.schema.json is stale: BMA_PROTO_WRITE=1 cargo test -p bma-exec --test oauth_schema"
    );
    let pinned = fs::read_to_string(&hash_path).unwrap();
    assert_eq!(
        pinned.trim(),
        hex::encode(Sha256::digest(committed.as_bytes()))
    );
}

fn validator_for(document: &Value, reference: &Value) -> jsonschema::Validator {
    let mut wrapped = document.clone();
    let map = wrapped.as_object_mut().unwrap();
    map.remove("oneOf");
    map.insert("$ref".into(), reference.clone());
    jsonschema::validator_for(&wrapped).unwrap()
}

#[test]
fn each_message_validates_and_unknown_fields_do_not() {
    let document = schema::generate();
    let samples = [
        json!({
            "v": 1, "org": "0192f0c0-1111-7000-8000-000000000001",
            "connection": "0192f0c0-3333-7000-8000-000000000003", "attempt": "attempt-1",
            "token_endpoint": "https://auth.example.com/token",
            "revocation_endpoint": "https://auth.example.com/revoke",
            "resource": "https://mcp.example.com/mcp", "code": "code", "verifier": "verifier",
            "redirect_uri": "https://app.example.com/cb", "client_id": "client",
            "binding": {
                "reference": "bma://oauth-binding",
                "item": "0192f0c0-7777-7000-8000-000000000030",
                "items": [{
                    "item_id": "0192f0c0-7777-7000-8000-000000000030", "version": 1,
                    "vault": "private", "ciphertext": "AA", "signer": "AA", "signature": "AA",
                }],
            },
        }),
        json!({
            "v": 1, "org": "0192f0c0-1111-7000-8000-000000000001",
            "connection": "0192f0c0-3333-7000-8000-000000000003",
            "secret_ref": "bma://oauth-0123456789abcdef0123456789abcdef01234567",
            "binding": {
                "reference": "bma://oauth-binding",
                "item": "0192f0c0-7777-7000-8000-000000000030",
                "items": [],
            },
            "egress": { "mode": "proxy" },
            "proxy": {
                "id": "0192f0c0-5555-7000-8000-000000000005", "kind": "http_connect",
                "host": "proxy.example.com", "port": 443, "tls_to_proxy": true,
                "secret": {
                    "reference": "bma://proxy-login",
                    "item": "0192f0c0-7777-7000-8000-000000000002",
                },
                "params": {}, "fallback_direct": false,
            },
            "items": [{
                "item_id": "0192f0c0-7777-7000-8000-000000000002", "version": 1,
                "vault": "private", "ciphertext": "AA", "signer": "AA", "signature": "AA",
            }],
        }),
        json!({
            "v": 1, "org": "0192f0c0-1111-7000-8000-000000000001",
            "connection": "0192f0c0-3333-7000-8000-000000000003", "attempt": "attempt-1",
        }),
        json!({
            "secret_ref": "bma://oauth-0", "expires_at": 1_900_000_000, "scope": null,
            "proxy_fallback": false,
        }),
        json!({ "forgotten": true, "revoked": false, "proxy_fallback": false }),
    ];
    let messages = document["x-messages"].as_array().unwrap();
    assert_eq!(messages.len(), samples.len());
    for (message, sample) in messages.iter().zip(samples) {
        let validator = validator_for(&document, &message["ref"]);
        assert!(validator.is_valid(&sample), "{message}: {sample}");
        let mut extra = sample.clone();
        extra["extra"] = json!(1);
        assert!(
            !validator.is_valid(&extra),
            "{message} refuses an unknown field"
        );
    }
}
