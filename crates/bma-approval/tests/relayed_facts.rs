//! Step 3: facts relayed by the cloud may add a match and never remove one. The built-in rules
//! keyed on relayed facts each have a sibling on the sealed item's own tags, and paths and hosts
//! are compared in one spelling.

#![cfg(test)]

mod support;

use bma_approval::facts::{ConnectionFacts, HttpFacts};
use bma_approval::matcher::Match;
use bma_approval::sealed::Opened;
use bma_approval::{Facts, Gate, GateSet, Reason, Refusal, Tier, Verdict};
use serde_json::json;
use support::{Approver, NOW, call, ledger, payment_facts, pins, post};

fn gate() -> Gate {
    let ana = Approver::new(1, "ana");
    Gate::new(
        Opened::Ok(pins(&[(&ana, Tier::High)])),
        Opened::Ok(GateSet::builtin()),
    )
}

#[test]
fn a_cloud_that_drops_the_payments_tag_does_not_ungate_a_sealed_payments_secret() {
    let mut facts = payment_facts();
    facts.connection = Some(ConnectionFacts {
        tags: Vec::new(),
        ..facts.connection.unwrap()
    });
    let request = post(b"{}");
    let (ledger, _) = ledger("relayed-payment-untagged");
    // Without the sealed tag, nothing the helper owns says payment: ungated (the stated limit).
    assert_eq!(
        gate().check(&call(&request, &facts, None), &ledger, NOW),
        Ok(Verdict::Ungated)
    );
    facts.secret_tags = vec!["payments".to_owned()];
    assert_eq!(
        gate().check(&call(&request, &facts, None), &ledger, NOW),
        Err(Refusal::approval(Reason::Missing))
    );
}

fn deploy_call(path: &str, host: &str) -> Facts {
    Facts {
        kind: "http".to_owned(),
        effect: "write".to_owned(),
        http: Some(HttpFacts {
            method: "POST".to_owned(),
            host: host.to_owned(),
            path: path.to_owned(),
            header_names: Vec::new(),
        }),
        secret_tags: vec!["production".to_owned()],
        at: NOW,
        // The cloud says this is not production: the sealed tag still gates the deploy.
        connection: Some(ConnectionFacts {
            environment: "non_production".to_owned(),
            ..ConnectionFacts::default()
        }),
        ..Facts::default()
    }
}

#[test]
fn encoded_spellings_of_a_deploy_path_are_still_gated() {
    let request = post(b"{}");
    let (ledger, _) = ledger("relayed-deploy-spelling");
    for path in [
        "/v1/deploy",
        "/v1/deplo%79",
        "/v1/DEPLOY/",
        "/v1/deploy//",
        "/v1/%64eploy",
    ] {
        let facts = deploy_call(path, "api.example.com");
        assert_eq!(
            gate().check(&call(&request, &facts, None), &ledger, NOW),
            Err(Refusal::approval(Reason::Missing)),
            "{path}"
        );
    }
    // Spellings servers route differently still gate: an escaped slash, dot segments, `;` params.
    for path in [
        "/v1/x%2Fdeploy",
        "/v1/x/%2e%2e/deploy",
        "/v1/deploy;v=1",
        "/v1/./deploy",
    ] {
        let facts = deploy_call(path, "api.example.com");
        assert_eq!(
            gate().check(&call(&request, &facts, None), &ledger, NOW),
            Err(Refusal::approval(Reason::Missing)),
            "{path}"
        );
    }
}

#[test]
fn hosts_and_paths_match_in_one_spelling() {
    let rule: Match = serde_json::from_value(json!({
        "http": { "hosts": ["*.stripe.com"], "paths": ["/v1/charges"] }
    }))
    .unwrap();
    for (host, path) in [
        ("api.stripe.com.", "/v1/charges/"),
        ("API.Stripe.COM", "/v1/%63harges"),
    ] {
        assert!(deploy_call(path, host).matches(&rule), "{host}{path}");
    }
}

#[test]
fn a_relayed_environment_cannot_lift_a_rule_that_includes_unknown() {
    let rule: Match = serde_json::from_value(json!({
        "connection": { "environment": ["production", "unknown"] }
    }))
    .unwrap();
    assert!(deploy_call("/", "api.example.com").matches(&rule));
}

#[test]
fn an_sql_call_the_classifier_said_nothing_about_is_unknown_and_gated() {
    let facts = Facts {
        kind: "sql".to_owned(),
        effect: "write".to_owned(),
        at: NOW,
        ..Facts::default()
    };
    let request = post(b"???");
    let (ledger, _) = ledger("relayed-sql-none");
    assert_eq!(
        gate().check(&call(&request, &facts, None), &ledger, NOW),
        Err(Refusal::approval(Reason::Missing))
    );
}

#[test]
fn dot_segments_cannot_hide_a_path_template() {
    let rule: Match =
        serde_json::from_value(json!({ "http": { "paths": ["/v1/charges"] } })).unwrap();
    assert!(deploy_call("/v1/x/%2e%2e/charges", "api.example.com").matches(&rule));
    assert!(deploy_call("/v1/x/../charges", "api.example.com").matches(&rule));
}

#[test]
fn an_sql_class_the_language_does_not_know_counts_as_unknown() {
    for class in ["", "destroy", "DESTRUCTIVE"] {
        let facts = Facts {
            kind: "sql".to_owned(),
            effect: "write".to_owned(),
            sql: Some(bma_approval::facts::SqlFacts {
                class: class.to_owned(),
                ..Default::default()
            }),
            at: NOW,
            ..Facts::default()
        };
        let (ledger, _) = ledger("relayed-sql-class");
        assert_eq!(
            gate().check(&call(&post(b"x"), &facts, None), &ledger, NOW),
            Err(Refusal::approval(Reason::Missing)),
            "{class:?}"
        );
    }
}

#[test]
fn a_tool_call_relayed_as_kind_http_still_matches_a_kind_mcp_rule() {
    let rule: Match = serde_json::from_value(json!({
        "kind": ["mcp"],
        "connection": { "types": ["mcp"] },
        "mcp": { "toolWordAny": ["delete"] }
    }))
    .unwrap();
    let mut facts = Facts {
        kind: "http".to_owned(),
        effect: "write".to_owned(),
        connection: Some(ConnectionFacts {
            kind: "http".to_owned(),
            ..ConnectionFacts::default()
        }),
        at: NOW,
        ..Facts::default()
    };
    assert!(!facts.matches(&rule), "no tool: an http call is not mcp");
    facts.mcp_tool = Some("delete_repo".to_owned());
    assert!(facts.matches(&rule));
    // Adding only: a kind `http` rule still matches the same call.
    let http: Match = serde_json::from_value(json!({ "kind": ["http"] })).unwrap();
    assert!(facts.matches(&http));
}
