//! What each sealed class gates on the sidecar (`gate::gate_set`). The built-in rules ask about
//! the connection's tags and environment, which the sidecar is never told: read as they are, a
//! sealed `payment` matched only a secret tagged exactly `payments`, `production_deploy` only one
//! tagged `production`, and `destroy_data` no HTTP call at all. A class the person sealed and
//! that silently never matches is a gate that is not there.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_approval::GateSet;
use bma_canon::{RequestContext, http_request};
use bma_exec::GateInput;
use bma_sidecar::gate::{HTTP_DELETE, UNKNOWN_CLASS, facts_of, gate_set};
use bma_sidecar::testing::{AGENT, CONNECTION, PROJECT, b64};
use bma_vault::managed::SignedGates;
use serde_json::json;

const ORG: &str = "0b9f3a52-6c1d-4e0f-8a7b-1c2d3e4f5a6b";

/// The ids of the rules of `set` that ask for a proof on this call, or `None` when none does.
/// The secret carries no tag at all: nothing but the sealed class decides.
fn gated_by(
    set: &GateSet,
    kind: &str,
    method: &str,
    url: &str,
    class: Option<&str>,
) -> Option<Vec<String>> {
    let call = json!({
        "v": 1, "id": "01000000000000000000000001", "org": ORG,
        "project": { "id": PROJECT, "ref": "acme/web" },
        "actor": { "person": null, "agent": AGENT, "client": null, "run": null, "token_kind": "agent" },
        "connection": { "id": CONNECTION, "kind": kind, "hosts": [] },
        "request": {}, "nonce": b64(&[7u8; 16]), "exp": 2_000_000_000u64
    });
    let request = bma_exec::parse(&serde_json::to_vec(&call).unwrap()).unwrap();
    let context = RequestContext {
        org: ORG.into(),
        project: PROJECT.into(),
        connection: CONNECTION.into(),
        actor: format!("agent:{AGENT}"),
        run: None,
        nonce: request.nonce.clone(),
        exp: request.exp,
    };
    let canonical = http_request(&context, method, url, &[], b"{}").unwrap();
    let input = GateInput {
        request: &request,
        canonical: &canonical,
        tags: &[],
        consent: &request.consent,
        approval: None,
        sql_class: class,
        list_hash: None,
        body: None,
        signed_gates: None,
    };
    set.requirement(&facts_of(&input, 42))
        .map(|needed| needed.rules)
}

fn sealed(classes: &[&str]) -> GateSet {
    let classes = classes.iter().map(|class| (*class).to_owned()).collect();
    gate_set(&SignedGates::new(vec!["0".repeat(64)], classes).unwrap())
}

const API: &str = "https://api.example.com/v1/charges";
const DEPLOY: &str = "https://api.example.com/v1/deploys/7";
const DB: &str = "https://db.example.com/";

#[test]
fn payment_gates_every_write_of_the_secret_whatever_its_tags() {
    let set = sealed(&["payment"]);
    for (kind, method, class) in [
        ("http", "POST", None),
        ("http", "DELETE", None),
        ("http", "PATCH", None),
        ("mcp_http", "POST", None),
        ("sql", "POST", Some("write")),
        ("sql", "POST", Some("destructive")),
    ] {
        let url = if kind == "sql" { DB } else { API };
        assert!(
            gated_by(&set, kind, method, url, class).is_some(),
            "{kind} {method} {class:?}"
        );
    }
    assert_eq!(gated_by(&set, "http", "GET", API, None), None);
    assert_eq!(gated_by(&set, "sql", "POST", DB, Some("read")), None);
}

#[test]
fn production_deploy_gates_a_write_to_a_deploy_path_with_no_environment_told() {
    let set = sealed(&["production_deploy"]);
    assert!(gated_by(&set, "http", "POST", DEPLOY, None).is_some());
    assert_eq!(gated_by(&set, "http", "GET", DEPLOY, None), None);
    assert_eq!(gated_by(&set, "http", "POST", API, None), None);
}

#[test]
fn destroy_data_gates_destructive_sql_and_an_http_delete() {
    let set = sealed(&["destroy_data"]);
    assert_eq!(
        gated_by(&set, "http", "DELETE", API, None),
        Some(vec![HTTP_DELETE.to_owned()])
    );
    for class in ["destructive", "unknown"] {
        assert!(
            gated_by(&set, "sql", "POST", DB, Some(class)).is_some(),
            "{class}"
        );
    }
    // Not gated by this class: a write that deletes nothing, a read, and an MCP call, whose
    // effect the sidecar cannot read (seal `payment` to gate every MCP call of a secret).
    assert_eq!(gated_by(&set, "http", "POST", API, None), None);
    assert_eq!(gated_by(&set, "sql", "POST", DB, Some("write")), None);
    assert_eq!(gated_by(&set, "sql", "POST", DB, Some("read")), None);
    assert_eq!(gated_by(&set, "mcp_http", "POST", API, None), None);
}

#[test]
fn a_class_no_built_in_rule_has_gates_every_call() {
    let set = sealed(&["a_class_of_a_later_build"]);
    assert_eq!(
        gated_by(&set, "http", "GET", API, None),
        Some(vec![UNKNOWN_CLASS.to_owned()])
    );
}
