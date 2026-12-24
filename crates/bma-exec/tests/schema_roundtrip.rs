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

/// What the executor refuses by a rule of its own, the schema refuses too, so a caller that
/// validates learns it before it sends: the plain values of a form, the store's fields with
/// their kind only, a link's lifetime.
#[test]
fn the_schema_is_as_strict_as_the_checks_on_fields_the_store_and_a_lifetime() {
    use bma_canon::{MAX_FIELD_VALUE, MAX_FIELDS, is_field_value};
    let request = validator("ExecRequest");
    let with = |edit: &dyn Fn(&mut Value)| {
        let mut message = http_request("https://api.example.com/", &["api.example.com"]);
        edit(&mut message);
        request.is_valid(&message)
    };
    let fields = |fields: Value| with(&|m| m["connection"]["fields"] = fields.clone());
    let many = |n: usize| -> Value {
        let named = (0..n).map(|i| (format!("field_{i}"), json!("x")));
        Value::Object(named.collect())
    };
    assert!(fields(many(MAX_FIELDS)) && !fields(many(MAX_FIELDS + 1)));
    for (value, plain) in [
        ("x".repeat(MAX_FIELD_VALUE), true),
        ("x".repeat(MAX_FIELD_VALUE + 1), false),
        ("Ana \u{f1}".to_owned(), true),
        ("a\0b".to_owned(), false),
        ("a\nb".to_owned(), false),
        ("a\u{7f}".to_owned(), false),
        ("a\u{85}b".to_owned(), false),
        ("a\u{a0}b\u{202f}c".to_owned(), true),
        ("a\u{200b}b".to_owned(), false),
        ("a\u{202e}b".to_owned(), false),
        ("a\u{2003}b".to_owned(), false),
        ("a\u{2800}b".to_owned(), false),
    ] {
        assert_eq!(is_field_value(&value), plain, "{value:?}");
        assert_eq!(fields(json!({ "account": value })), plain, "{value:?}");
    }
    for name in ["Account", "", "1st", "a-b"] {
        assert!(!fields(json!({ name: "x" })), "{name}");
    }

    let store = json!({ "endpoint": "s3.example.com", "bucket": "b", "path_style": true });
    let kind = |kind: &str, s3: Option<&Value>| {
        with(&|m| {
            m["connection"]["kind"] = json!(kind);
            if let Some(s3) = s3 {
                m["connection"]["s3"] = s3.clone();
            }
        })
    };
    assert!(kind("s3_presign", Some(&store)) && !kind("s3_presign", None));
    assert!(kind("http", None) && !kind("http", Some(&store)));

    let presign = validator("PresignRequest");
    let link = |minutes: u64, share: bool| {
        presign.is_valid(&json!({
            "method": "GET", "bucket": "b", "key": "k", "minutes": minutes, "share": share
        }))
    };
    assert!(link(1, false) && link(10_080, true));
    assert!(!link(0, false) && !link(10_081, true));
}

/// The pattern and the rule are one, character by character, over the blocks that hold every kind
/// the rule names. (An unassigned character is left to the Unicode version of each.)
#[test]
fn the_pattern_of_a_plain_value_is_the_executors_rule() {
    let schema = validator("PlainFields");
    let mut seen = 0;
    for block in [
        0..=0x377,
        0x600..=0x6ff,
        0x115f..=0x1160,
        0x17b4..=0x17b5,
        0x180b..=0x180f,
        0x2000..=0x206f,
        0x2800..=0x28ff,
        0x3000..=0x303f,
        0x3164..=0x3164,
        0xe000..=0xe00f,
        0xfe00..=0xfe0f,
        0xfeff..=0xfeff,
        0x1_f600..=0x1_f64f,
        0xe_0000..=0xe_01ef,
        0x10_fffd..=0x10_ffff,
    ] {
        for one in block.filter_map(char::from_u32) {
            let shown = !bma_canon::is_unseen(one);
            let message = json!({ "account": format!("a{one}b") });
            assert_eq!(schema.is_valid(&message), shown, "{one:?}");
            seen += usize::from(shown);
        }
    }
    assert!(seen > 1_000);
}
