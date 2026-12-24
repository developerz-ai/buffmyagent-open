//! The committed `proto/enrolment.v1.schema.json` is the generated one, its hash is current, and
//! it accepts exactly the answers the helper reads.
//!
//! `BMA_PROTO_WRITE=1 cargo test -p bma-pairing --test enrolment_schema` rewrites the schema and
//! its hash after a change to the types.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::fs;
use std::path::PathBuf;

use bma_approval::GateSet;
use bma_approval::gates::{ConsentFromCloud, GateRule, Level};
use bma_approval::matcher::{
    ConnectionMatch, ExtractedMatch, HttpMatch, Match, McpMatch, SqlMatch, TimeMatch,
};
use bma_approval::pins::Tier;
use bma_pairing::schema;
use bma_pairing::wire::{Minted, POLL_PATH, Polled, REFUSALS, START_PATH, Started, TOKEN_PATH};
use bma_types::Code;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use support::{ORIGIN, Passkey};

fn proto_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../proto")
}

#[test]
fn committed_schema_equals_generated_and_its_hash_is_current() {
    let schema_path = proto_dir().join("enrolment.v1.schema.json");
    let hash_path = proto_dir().join("enrolment.v1.schema.sha256");
    let generated = schema::render();
    if std::env::var_os("BMA_PROTO_WRITE").is_some() {
        fs::write(&schema_path, &generated).unwrap();
        let hash = hex::encode(Sha256::digest(generated.as_bytes()));
        fs::write(&hash_path, format!("{hash}\n")).unwrap();
    }
    let committed = fs::read_to_string(&schema_path).unwrap();
    assert!(
        committed == generated,
        "proto/enrolment.v1.schema.json is stale: BMA_PROTO_WRITE=1 cargo test -p bma-pairing --test enrolment_schema"
    );
    let pinned = fs::read_to_string(&hash_path).unwrap();
    assert_eq!(
        pinned.trim(),
        hex::encode(Sha256::digest(committed.as_bytes()))
    );
}

/// The published schema of what `path` answers; of a refusal for `None`.
fn published(path: Option<&str>) -> jsonschema::Validator {
    let mut document = schema::generate();
    let messages = document["x-messages"].as_array().unwrap();
    let message = messages
        .iter()
        .find(|m| m["path"].as_str() == path)
        .unwrap();
    let reference = message["ref"].clone();
    let map = document.as_object_mut().unwrap();
    map.remove("oneOf");
    map.insert("$ref".into(), reference);
    jsonschema::validator_for(&document).unwrap()
}

/// A value of another JSON type.
fn other_type(value: &Value) -> Value {
    match value {
        Value::String(_) => json!(7),
        _ => json!("another type"),
    }
}

/// `answer` with one thing wrong or different, for every member and element at every depth: gone,
/// `null`, of another type, or with a member beside it nobody declared.
fn variants(answer: &Value) -> Vec<(String, Value)> {
    fn walk(root: &Value, at: &str, out: &mut Vec<(String, Value)>) {
        let here = root.pointer(at).unwrap();
        let mut with = |what: &str, change: &dyn Fn(&mut Value)| {
            let mut changed = root.clone();
            change(changed.pointer_mut(at).unwrap());
            out.push((format!("{what} {at}"), changed));
        };
        with("null at", &|value| *value = Value::Null);
        with("another type at", &|value| *value = other_type(value));
        let inside: Vec<String> = match here {
            Value::Object(members) => {
                with("an unknown member in", &|value| value["unknown"] = json!(1));
                for name in members.keys() {
                    with(&format!("no {name} in"), &|value| {
                        value.as_object_mut().unwrap().remove(name);
                    });
                }
                members.keys().cloned().collect()
            }
            Value::Array(items) => (0..items.len()).map(|i| i.to_string()).collect(),
            _ => Vec::new(),
        };
        for name in inside {
            walk(root, &format!("{at}/{name}"), out);
        }
    }
    let mut out = vec![("the answer".to_owned(), answer.clone())];
    walk(answer, "", &mut out);
    out
}

/// The schema and the reader agree on `answer` and on every variant of it.
fn agree<T: DeserializeOwned>(path: &str, answer: &Value) {
    let published = published(Some(path));
    assert!(published.is_valid(answer), "{answer}");
    let variants = variants(answer);
    assert!(variants.iter().any(|(_, value)| !published.is_valid(value)));
    for (what, value) in variants {
        let read = serde_json::from_str::<T>(&value.to_string()).is_ok();
        assert_eq!(published.is_valid(&value), read, "{path}: {what}");
    }
}

/// A rule with every member set. No `..Default`: a new member does not compile until it is here,
/// and then not pass until the schema has it.
fn every_member() -> Match {
    let words = || Some(vec!["a word".to_owned()]);
    Match {
        kind: words(),
        effect: words(),
        token_kind: words(),
        connection: Some(ConnectionMatch {
            ids: words(),
            types: words(),
            tags_any: words(),
            tags_none: words(),
            environment: words(),
        }),
        projects: words(),
        agent_definitions: words(),
        http: Some(HttpMatch {
            methods: words(),
            hosts: words(),
            paths: words(),
            segment_any: words(),
            header_name_any: words(),
        }),
        sql: Some(SqlMatch {
            classes: words(),
            statements: words(),
            objects: words(),
            unbounded: Some(true),
        }),
        mcp: Some(McpMatch {
            tools: words(),
            tool_word_any: words(),
        }),
        extracted: Some(ExtractedMatch {
            amount_gte_minor: Some(-1),
            currency: words(),
            target_env_in: words(),
            target_env_absent: Some(false),
            graphql_operation_any: words(),
        }),
        secret_tags_any: words(),
        tainted: Some(true),
        time: Some(TimeMatch {
            tz: "UTC".to_owned(),
            days: vec![1, 7],
            from: "09:00".to_owned(),
            to: "17:00".to_owned(),
        }),
    }
}

/// An approved answer with `gates`.
fn approved(gates: &GateSet) -> Value {
    let person = Passkey::new(1, support::USER);
    let relayed = person.relayed();
    json!({
        "state": "approved",
        "helper_id": "hlp_01jabcdefghjkmnpqrstvwxyz0",
        "org": support::ORG,
        "org_slug": "acme",
        "approvers": [{
            "device": relayed.device, "user": relayed.user, "name": relayed.name,
            "spki": relayed.spki,
        }],
        "assertion": person.assert(&"0".repeat(64), ORIGIN),
        "gates": gates,
        "origins": [ORIGIN],
        "rp_id": support::RP_ID,
    })
}

#[test]
fn a_started_answer_is_read_exactly_as_published() {
    agree::<Started>(
        START_PATH,
        &json!({
            "enrolment_id": support::ENROLMENT, "user_code": "ABCD2345",
            "verification_uri": format!("{ORIGIN}/helpers/enrol"),
            "expires_in": 600, "interval": 5,
        }),
    );
}

#[test]
fn a_polled_answer_is_read_exactly_as_published() {
    let rule = |level, tier| GateRule {
        id: "destroy.everything".to_owned(),
        class: "destroy_data".to_owned(),
        matches: every_member(),
        level,
        tier,
        quorum: 1,
    };
    let every = GateSet {
        rev: 1,
        rules: vec![
            rule(Level::Consent, Tier::Low),
            rule(Level::Signed, Tier::High),
        ],
        consent_from_cloud: ConsentFromCloud::Refuse,
    };
    agree::<Polled>(POLL_PATH, &json!({ "state": "pending" }));
    agree::<Polled>(POLL_PATH, &approved(&every));
    agree::<Polled>(POLL_PATH, &approved(&GateSet::builtin()));
}

#[test]
fn a_minted_token_is_read_exactly_as_published() {
    let answer = json!({ "token": "bmh_not-a-real-token", "expires_in": 3600 });
    agree::<Minted>(TOKEN_PATH, &answer);
}

#[test]
fn a_minted_token_and_its_life_are_held_to_the_published_bounds() {
    let published = published(Some(TOKEN_PATH));
    let long = |characters: usize| format!("bmh_{}", "x".repeat(characters - 4));
    let tokens = [
        ("the shortest", "bmh_x".to_owned(), true),
        ("the first and last printable", "bmh_!~".to_owned(), true),
        ("256 characters", long(256), true),
        ("257 characters", long(257), false),
        ("nothing after the prefix", "bmh_".to_owned(), false),
        ("empty", String::new(), false),
        ("another prefix", "bmx_abc".to_owned(), false),
        ("the prefix in capitals", "BMH_abc".to_owned(), false),
        ("the prefix further in", " bmh_abc".to_owned(), false),
        ("a space", "bmh_a b".to_owned(), false),
        ("a line break at the end", "bmh_abc\n".to_owned(), false),
        ("a control character", "bmh_a\u{7f}".to_owned(), false),
        ("a non-ASCII letter", "bmh_é".to_owned(), false),
    ]
    .map(|(what, token, ok)| (what, json!({ "token": token, "expires_in": 3600 }), ok));
    let lives = [("no life", 0_u64, false), ("a second", 1, true)]
        .map(|(what, life, ok)| (what, json!({ "token": "bmh_x", "expires_in": life }), ok));
    for (what, answer, ok) in tokens.into_iter().chain(lives) {
        assert_eq!(published.is_valid(&answer), ok, "the schema: {what}");
        let read = serde_json::from_value::<Minted>(answer).is_ok();
        assert_eq!(read, ok, "the reader: {what}");
    }
}

#[test]
fn a_refusal_carries_a_code_the_helper_knows_from_these_routes() {
    let published = published(None);
    for code in Code::ALL {
        // An app says more to a person than the code.
        let refusal = json!({ "code": code.as_str(), "cause": "why", "fix": "what to do" });
        assert_eq!(
            published.is_valid(&refusal),
            REFUSALS.contains(code),
            "{code}"
        );
    }
    assert!(!published.is_valid(&json!({ "cause": "no code" })));
}
