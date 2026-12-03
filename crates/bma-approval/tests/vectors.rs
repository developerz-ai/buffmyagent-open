//! Match language v1 and the built-in gate set, checked against cases written out here.
//!
//! `vectors/canonical-request.json` (copied by hash from `102/04`) carries two groups that
//! `bma-canon` leaves to this crate: `signatures` (DER ECDSA over the canonical bytes) and
//! `webauthn` (the step-up challenge). Both run here.
//!
//! The other contract files are `106/01`'s `approval-statements.json` and `policy-match.json`,
//! copied by hash into `vectors/` once 106 publishes them. Until then the ignored test below names the wait,
//! and the cases here hold this implementation to the words of `106/01`: each key alone, AND across
//! keys, glob edges, empty arrays and oversize refused.

#![cfg(test)]

mod support;

use bma_approval::encoding::{b64u, b64u_decode, sha256_hex};
use bma_approval::facts::{ConnectionFacts, Extracted, HttpFacts};
use bma_approval::glob::{has_word, host_matches, path_matches, words};
use bma_approval::matcher::{Invalid, Match};
use bma_approval::sig::verify_p256;
use bma_approval::webauthn::challenge;
use bma_approval::{Facts, GateSet};
use p256::ecdsa::VerifyingKey;
use p256::pkcs8::EncodePublicKey;
use serde_json::json;

/// The built-in set is the human-required catalog copied by id. A change to it is deliberate:
/// update this pin in the same change, and the app's copy (`106/05`) with it.
const BUILTIN_SHA256: &str = "81c9037a4aa9c1f0f840b0639f56c86296ffe07afd8533cec5599790a909aa44";

#[test]
#[ignore = "waits on 106/01: packages/domain/vectors/approval-statements.json and policy-match.json"]
fn the_contract_vectors_match_by_hash() {
    for name in ["approval-statements", "policy-match"] {
        let path =
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/").to_owned() + name + ".json";
        assert!(
            std::path::Path::new(&path).exists(),
            "{name}.json is not copied yet"
        );
    }
}

#[test]
fn the_builtin_set_is_pinned() {
    let set = GateSet::builtin();
    set.validate().unwrap();
    let ids: Vec<&str> = set.rules.iter().map(|rule| rule.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "payment.tagged",
            "payment.secret-tagged",
            "deploy.generic-path",
            "deploy.secret-tagged",
            "destroy.sql"
        ]
    );
    assert_eq!(set.sha256(), BUILTIN_SHA256);
}

fn canonical_vectors() -> serde_json::Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/canonical-request.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn canonical_of(file: &serde_json::Value, name: &str) -> String {
    let requests = file["requests"].as_array().unwrap();
    let request = requests.iter().find(|r| r["name"] == name).unwrap();
    request["canonical"].as_str().unwrap().to_owned()
}

#[test]
fn canonical_request_signature_vectors() {
    let file = canonical_vectors();
    let cases = file["signatures"].as_array().unwrap();
    assert!(cases.len() >= 4);
    for case in cases {
        let point = b64u_decode(case["public_key_x963"].as_str().unwrap()).unwrap();
        let spki = VerifyingKey::from_sec1_bytes(&point)
            .unwrap()
            .to_public_key_der()
            .unwrap()
            .into_vec();
        let der = b64u_decode(case["signature_der"].as_str().unwrap()).unwrap();
        let canonical = canonical_of(&file, case["request_name"].as_str().unwrap());
        let valid = verify_p256(&spki, canonical.as_bytes(), &der);
        assert_eq!(valid, case["valid"].as_bool().unwrap(), "{}", case["name"]);
    }
}

#[test]
fn canonical_request_webauthn_vectors() {
    let file = canonical_vectors();
    let cases = file["webauthn"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let nonce = b64u_decode(case["nonce"].as_str().unwrap()).unwrap();
        let canonical = canonical_of(&file, case["request_name"].as_str().unwrap());
        let digest = sha256_hex(canonical.as_bytes());
        let user = case["user_id"].as_str().unwrap();
        let derived = b64u(&challenge(&nonce, digest.as_bytes(), user));
        assert_eq!(
            derived,
            case["challenge"].as_str().unwrap(),
            "{}",
            case["name"]
        );
    }
}

fn parsed(value: serde_json::Value) -> Match {
    serde_json::from_value(value).unwrap()
}

fn http_call(method: &str, host: &str, path: &str) -> Facts {
    Facts {
        kind: "http".to_owned(),
        effect: Facts::effect_of_method(method).to_owned(),
        http: Some(HttpFacts {
            method: method.to_owned(),
            host: host.to_owned(),
            path: path.to_owned(),
            header_names: vec!["X-Amz-Target".to_owned()],
        }),
        ..Facts::default()
    }
}

#[test]
fn host_globs() {
    assert!(host_matches("*.stripe.com", "api.stripe.com"));
    assert!(!host_matches("*.stripe.com", "stripe.com.evil.test"));
    assert!(!host_matches("*.stripe.com", "stripe.com"));
    assert!(!host_matches("*.stripe.com", "a.b.stripe.com"));
    assert!(host_matches("API.Stripe.com", "api.stripe.com"));
}

#[test]
fn path_templates() {
    assert!(path_matches("/v1/customers/*", "/v1/customers/cus_1"));
    assert!(!path_matches("/v1/customers/*", "/v1/customers/"));
    assert!(!path_matches(
        "/v1/customers/*",
        "/v1/customers/cus_1/sources"
    ));
    assert!(path_matches(
        "/repos/*/*/git/refs/**",
        "/repos/a/b/git/refs/heads/main"
    ));
    assert!(!path_matches(
        "/repos/*/*/git/refs/**",
        "/repos/a/b/git/refs"
    ));
    // A regular expression metacharacter is a literal.
    assert!(!path_matches("/v1/.*", "/v1/anything"));
    assert!(path_matches("/v1/.*", "/v1/.*"));
}

#[test]
fn tool_words() {
    assert_eq!(words("refundPayment"), ["refund", "payment"]);
    assert_eq!(
        words("bank.transfer_funds-now"),
        ["bank", "transfer", "funds", "now"]
    );
    assert!(has_word("transferFunds", "transfer_funds"));
    assert!(!has_word("transfer", "transfer_funds"));
    assert!(!has_word("prepay", "pay"));
}

#[test]
fn each_key_alone_and_keys_anded() {
    let post = http_call("POST", "api.example.com", "/v1/deployments/42/promote");
    let cases = [
        (json!({ "kind": ["http"] }), true),
        (json!({ "kind": ["sql"] }), false),
        (json!({ "effect": ["write"] }), true),
        (json!({ "http": { "methods": ["post"] } }), true),
        (json!({ "http": { "hosts": ["*.example.com"] } }), true),
        (json!({ "http": { "segmentAny": ["PROMOTE"] } }), true),
        (
            json!({ "http": { "headerNameAny": ["x-amz-target"] } }),
            true,
        ),
        (
            json!({ "http": { "paths": ["/v1/deployments/*/promote"] } }),
            true,
        ),
        (json!({ "sql": { "classes": ["destructive"] } }), false),
        (json!({ "kind": ["http"], "effect": ["read"] }), false),
        (
            json!({ "kind": ["http", "sql"], "http": { "methods": ["GET", "POST"] } }),
            true,
        ),
        (json!({ "tokenKind": ["agent"] }), false),
        (json!({ "tainted": false }), true),
        (json!({ "secretTagsAny": ["payments"] }), false),
    ];
    for (index, (value, expected)) in cases.into_iter().enumerate() {
        let rule = parsed(value);
        rule.validate().unwrap();
        assert_eq!(post.matches(&rule), expected, "case {index}");
    }
}

#[test]
fn a_relayed_fact_adds_a_match_and_never_removes_one() {
    let mut call = http_call("POST", "api.example.com", "/v1/charges");
    let tagged = parsed(json!({ "connection": { "tagsAny": ["payments"] } }));
    let not_tagged = parsed(json!({ "connection": { "tagsNone": ["sandbox"] } }));
    assert!(!call.matches(&tagged));
    call.connection = Some(ConnectionFacts {
        tags: vec!["payments".to_owned(), "sandbox".to_owned()],
        ..ConnectionFacts::default()
    });
    assert!(call.matches(&tagged));
    // The cloud's `sandbox` tag cannot lift a `tagsNone` rule: without it the rule matches.
    assert!(call.matches(&not_tagged));
}

#[test]
fn extracted_and_time() {
    let mut call = http_call("POST", "api.example.com", "/v1/charges");
    call.extracted = Extracted {
        amount_minor: Some(5000),
        currency: Some("eur".to_owned()),
        ..Extracted::default()
    };
    // 2030-01-07 is a Monday; 10:30 UTC.
    call.at = 1_893_974_400 + 10 * 3600 + 1800;
    let cases = [
        (
            json!({ "extracted": { "amountGteMinor": 5000, "currency": ["EUR"] } }),
            true,
        ),
        (json!({ "extracted": { "amountGteMinor": 5001 } }), false),
        (json!({ "extracted": { "targetEnvAbsent": true } }), true),
        (
            json!({ "extracted": { "targetEnvIn": ["production"] } }),
            false,
        ),
        (
            json!({ "time": { "tz": "UTC", "days": [1], "from": "09:00", "to": "17:00" } }),
            true,
        ),
        (
            json!({ "time": { "tz": "UTC", "days": [2], "from": "09:00", "to": "17:00" } }),
            false,
        ),
        (
            json!({ "time": { "tz": "UTC", "days": [1], "from": "22:00", "to": "06:00" } }),
            false,
        ),
        // Another zone counts as inside the window: never narrower than the person wrote.
        (
            json!({ "time": { "tz": "Europe/Madrid", "days": [2], "from": "00:00", "to": "00:01" } }),
            true,
        ),
    ];
    for (index, (value, expected)) in cases.into_iter().enumerate() {
        let rule = parsed(value);
        rule.validate().unwrap();
        assert_eq!(call.matches(&rule), expected, "case {index}");
    }
}

#[test]
fn bounds_are_refused() {
    let many: Vec<String> = (0..33).map(|n| format!("t{n}")).collect();
    let cases = [
        (json!({ "kind": [] }), "empty"),
        (json!({ "kind": ["ftp"] }), "enum"),
        (json!({ "projects": many }), "members"),
        (json!({ "secretTagsAny": ["x".repeat(257)] }), "string"),
        (
            json!({ "time": { "tz": "UTC", "days": [8], "from": "09:00", "to": "17:00" } }),
            "time",
        ),
        (
            json!({ "time": { "tz": "UTC", "days": [1], "from": "+9:00", "to": "17:00" } }),
            "time",
        ),
        (
            json!({ "time": { "tz": "UTC", "days": [1], "from": "09:00", "to": "09:00" } }),
            "time",
        ),
        (
            json!({ "http": { "hosts": (0..30).map(|n| format!("{}.example.com", "h".repeat(150 + n))).collect::<Vec<_>>() } }),
            "size",
        ),
    ];
    for (value, rule) in cases {
        assert_eq!(parsed(value).validate(), Err(Invalid(rule)));
    }
    assert!(serde_json::from_value::<Match>(json!({ "regex": ".*" })).is_err());
}
