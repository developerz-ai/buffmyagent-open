//! `proto/exec.v1.schema.json` is the schema generated from the serde types, its hash is current,
//! and real messages validate against it: a request the executor accepts and the result it gave.
//!
//! `BMA_PROTO_WRITE=1 cargo test -p bma-exec --test schema_roundtrip` rewrites the schema and its
//! hash after a change to the types. Slice 13 copies the file into the app by that hash.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod exec_support;

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use bma_exec::{ExecResult, schema};
use exec_support::{bytes, executor, http_request, item_id, sealed_value, with_secret};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use support::{broker, reply, single};

fn proto_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../proto")
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn committed_schema_equals_generated_and_its_hash_is_current() {
    let schema_path = proto_dir().join("exec.v1.schema.json");
    let hash_path = proto_dir().join("exec.v1.schema.sha256");
    let generated = schema::render();
    if std::env::var_os("BMA_PROTO_WRITE").is_some() {
        fs::write(&schema_path, &generated).unwrap();
        fs::write(
            &hash_path,
            format!("{}\n", sha256_hex(generated.as_bytes())),
        )
        .unwrap();
    }
    let committed = fs::read_to_string(&schema_path).unwrap();
    assert!(
        committed == generated,
        "proto/exec.v1.schema.json is stale: BMA_PROTO_WRITE=1 cargo test -p bma-exec --test schema_roundtrip"
    );
    let pinned = fs::read_to_string(&hash_path).unwrap();
    assert_eq!(pinned.trim(), sha256_hex(committed.as_bytes()));
}

fn validator(name: &str) -> jsonschema::Validator {
    let mut document = schema::generate();
    let map = document.as_object_mut().unwrap();
    map.remove("oneOf");
    map.insert("$ref".into(), json!(format!("#/$defs/{name}")));
    jsonschema::validator_for(&document).unwrap()
}

fn assert_valid(validator: &jsonschema::Validator, value: &Value) {
    let errors: Vec<String> = validator
        .iter_errors(value)
        .map(|e| format!("{} at {}", e, e.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{errors:#?}\n{value:#}");
}

#[tokio::test]
async fn a_real_request_and_its_result_validate_and_round_trip() {
    let (net, pki, _server) = single(Arc::new(|_| reply(200, &[], b"hello"))).await;
    let exec = executor(broker(&net, &pki), "replica-a");
    let item = item_id(1);
    let items = vec![sealed_value(
        item,
        b"canary-schema-0001",
        &["api.example.com"],
        bma_vault::Injection::Bearer,
    )];
    let request = with_secret(
        http_request("https://api.example.com/", &["api.example.com"]),
        item,
        items,
    );
    assert_valid(&validator("ExecRequest"), &request);
    let result = exec.run_json(&bytes(&request)).await;
    assert_eq!(result.code, None, "{result:?}");
    let value = serde_json::to_value(&result).unwrap();
    assert_valid(&validator("ExecResult"), &value);
    let back: ExecResult = serde_json::from_value(value).unwrap();
    assert_eq!(back, result);
}

#[test]
fn the_schema_refuses_what_the_types_refuse() {
    let request = validator("ExecRequest");
    let mut message = http_request("https://api.example.com/", &[]);
    message["extra"] = json!(1);
    assert!(!request.is_valid(&message));
    let mut message = http_request("https://api.example.com/", &[]);
    message.as_object_mut().unwrap().remove("nonce");
    assert!(!request.is_valid(&message));
    let refused = serde_json::to_value(ExecResult::refusal(
        "",
        &bma_broker::Refusal::from(bma_types::Code::HostNotBound),
    ))
    .unwrap();
    assert_valid(&validator("ExecResult"), &refused);
    let mut bad = refused;
    bad["code"] = json!("X_NOT_A_CODE");
    assert!(!validator("ExecResult").is_valid(&bad));
}
