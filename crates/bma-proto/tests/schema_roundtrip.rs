//! The committed schema is the generated one, its hash is current, and every example in
//! `proto/examples/` validates against it (envelope or reply, then its body) and round-trips.
//!
//! `BMA_PROTO_WRITE=1 cargo test -p bma-proto --test schema_roundtrip` rewrites the schema and
//! its hash after a change to the types.

use std::fs;
use std::path::PathBuf;

use bma_proto::messages::MAX_GATE_COUNTER;
use bma_proto::{Envelope, Reply, schema};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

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
    let schema_path = proto_dir().join("helper.v1.schema.json");
    let hash_path = proto_dir().join("helper.v1.schema.sha256");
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
        "proto/helper.v1.schema.json is stale: BMA_PROTO_WRITE=1 cargo test -p bma-proto --test schema_roundtrip"
    );
    let pinned = fs::read_to_string(&hash_path).unwrap();
    assert_eq!(pinned.trim(), sha256_hex(committed.as_bytes()));
}

/// The schema with `$ref` at the root: one definition, resolved against the whole document.
fn def_validator(
    document: &Value,
    reference: &str,
) -> Result<jsonschema::Validator, jsonschema::ValidationError<'static>> {
    let mut wrapped = document.clone();
    if let Some(map) = wrapped.as_object_mut() {
        map.remove("oneOf");
        map.insert("$ref".into(), json!(reference));
    }
    jsonschema::validator_for(&wrapped)
}

#[test]
fn every_example_validates_and_round_trips() {
    let document = schema::generate();
    let root = jsonschema::validator_for(&document).unwrap();
    let messages = document["x-messages"].as_array().unwrap().clone();
    let mut entries: Vec<_> = fs::read_dir(proto_dir().join("examples"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    entries.sort();
    assert!(entries.len() >= 10, "the examples are read");
    for path in entries {
        let name = path.display().to_string();
        let example: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert!(root.is_valid(&example), "{name} is not a v1 message");
        let is_reply = example.get("ok").is_some();
        let again = if is_reply {
            serde_json::to_value(serde_json::from_value::<Reply>(example.clone()).unwrap())
        } else {
            serde_json::to_value(serde_json::from_value::<Envelope>(example.clone()).unwrap())
        }
        .unwrap();
        assert_eq!(again, example, "{name} does not round-trip");

        let t = example["t"].as_str().unwrap();
        let (base, field) = match t.strip_suffix(".result") {
            Some(base) => (base, "result"),
            None => (t, "body"),
        };
        let row = messages.iter().find(|row| row["t"] == base);
        assert!(
            row.is_some() || base == "unknown",
            "{name}: {base} is not in x-messages"
        );
        let reference = row.map_or(&Value::Null, |row| &row[field]);
        if let (Some(reference), true) = (reference.as_str(), example["ok"] != json!(false)) {
            let body = def_validator(&document, reference).unwrap();
            assert!(
                body.is_valid(&example["body"]),
                "{name}: body is not {reference}"
            );
        }
    }
}

/// The node reads frames as JSON numbers, exact up to 2^53 - 1: a larger counter arrives as
/// another one.
#[test]
fn a_gate_set_counter_stays_where_json_is_exact() {
    let document = schema::generate();
    let gate_set = def_validator(&document, "#/$defs/GateSet").unwrap();
    let of = |counter: u64| json!({"counter": counter, "sha256": "0".repeat(64)});
    for counter in [0, 3, MAX_GATE_COUNTER] {
        assert!(gate_set.is_valid(&of(counter)), "{counter}");
    }
    for counter in [MAX_GATE_COUNTER + 1, u64::MAX] {
        assert!(!gate_set.is_valid(&of(counter)), "{counter}");
    }
}

#[test]
fn a_planted_bad_example_is_refused() {
    let document = schema::generate();
    let root = jsonschema::validator_for(&document).unwrap();
    for bad in [
        json!({"p": "other", "v": 1, "t": "ping", "body": {}}),
        json!({"p": "bma.helper", "v": 0, "t": "ping", "body": {}}),
        json!({"p": "bma.helper", "v": 1, "t": "Ping", "body": {}}),
        json!({"p": "bma.helper", "v": 1, "t": "ping", "body": []}),
        json!({"p": "bma.helper", "v": 1, "t": "ping.result", "ok": false, "code": "X_NOPE", "body": {}}),
        json!({"p": "bma.helper", "v": 1, "t": "ping.result", "ok": false, "body": {}}),
        json!({"p": "bma.helper", "v": 1, "t": "ping.result", "ok": true, "code": "X_HELPER_BUSY", "body": {}}),
    ] {
        assert!(!root.is_valid(&bad), "{bad} passed");
    }
    let hello = def_validator(&document, "#/$defs/Hello").unwrap();
    assert!(!hello.is_valid(&json!({"helper_version": "0.1.0"})));
}
