//! What a rule reads is what the canonical request must show of the plain fields, so the list a
//! rule answers is held against the plan builder: a plan builds from those fields alone, and
//! from no fewer.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_broker::SecretBytes;
use bma_broker::inject_plan::{Fields, InjectPlan, InjectRule};
use serde_json::json;

/// One rule of every kind, with the fields it reads: `(name, sealed)`.
fn kinds() -> Vec<(serde_json::Value, Vec<(&'static str, bool)>)> {
    let template = "{{tenant}}:{{api_key}}";
    let both = vec![("tenant", false), ("api_key", true)];
    vec![
        (
            json!({ "kind": "header", "name": "x-tenant", "template": template }),
            both.clone(),
        ),
        (
            json!({ "kind": "query", "name": "tenant", "template": template }),
            both.clone(),
        ),
        (
            json!({ "kind": "path", "segment": 0, "template": template }),
            both.clone(),
        ),
        (
            json!({ "kind": "json_body", "pointer": "/tenant", "template": template }),
            both.clone(),
        ),
        (
            json!({ "kind": "form_body", "name": "tenant", "template": template }),
            both,
        ),
        (
            json!({ "kind": "basic", "username": "tenant", "password": "api_key" }),
            vec![("tenant", false), ("api_key", true)],
        ),
        (
            json!({ "kind": "sql_login", "username": "tenant", "password": "api_key",
                "database": "database" }),
            vec![("tenant", false), ("api_key", true), ("database", false)],
        ),
        (
            json!({ "kind": "sigv4", "access_key_id": "key_id", "secret_access_key": "api_key",
                "session_token": "session", "region": "eu-west-1", "service": "execute-api" }),
            vec![("key_id", false), ("api_key", true), ("session", false)],
        ),
    ]
}

fn fields<'a>(names: impl Iterator<Item = &'a (&'static str, bool)>) -> Fields {
    let mut fields = Fields::new();
    for (name, sealed) in names {
        if *sealed {
            let words = ["plain", "words", "only"].join("-").into_bytes();
            fields.insert_sealed(name, SecretBytes::new(words)).unwrap();
        } else {
            fields.insert_agent(name, "acme".to_owned()).unwrap();
        }
    }
    fields
}

#[test]
fn a_plan_builds_from_exactly_the_fields_its_rule_says_it_reads() {
    for (rule, reads) in kinds() {
        let parsed: InjectRule = serde_json::from_value(rule.clone()).unwrap();
        let mut said = parsed.reads().unwrap();
        let mut expected: Vec<&str> = reads.iter().map(|(name, _)| *name).collect();
        said.sort_unstable();
        expected.sort_unstable();
        assert_eq!(said, expected, "{rule}");
        let rules = [parsed];
        assert!(
            InjectPlan::build(&rules, &fields(reads.iter()), 0).is_ok(),
            "{rule}"
        );
        for missing in &reads {
            let fewer = fields(reads.iter().filter(|field| *field != missing));
            assert!(
                InjectPlan::build(&rules, &fewer, 0).is_err(),
                "{rule} builds without {}",
                missing.0
            );
        }
    }
}

#[test]
fn a_one_time_code_reads_its_seed_and_a_template_reads_the_code() {
    let rules: Vec<InjectRule> = serde_json::from_value(json!([
        { "kind": "totp", "seed": "otp_seed" },
        { "kind": "header", "name": "x-otp", "template": "{{code}}" }
    ]))
    .unwrap();
    assert_eq!(rules[0].reads().unwrap(), ["otp_seed"]);
    assert_eq!(rules[1].reads().unwrap(), ["code"]);
}

#[test]
fn a_template_that_does_not_parse_is_refused_not_read_as_nothing() {
    let rule = InjectRule::Header {
        name: "x-tenant".to_owned(),
        template: "{{tenant".to_owned(),
    };
    assert!(rule.reads().is_err());
}
