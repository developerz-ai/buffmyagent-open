//! What each sealed class gates on the sidecar (`gate::gate_set`). The built-in rules ask about
//! the connection's tags and environment, which the sidecar is never told: read as they are, a
//! sealed `payment` matched only a secret tagged exactly `payments`, `production_deploy` only one
//! tagged `production`, and `destroy_data` no HTTP call at all. A class the person sealed and
//! that silently never matches is a gate that is not there.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_approval::GateSet;
use bma_canon::{RequestContext, http_request};
use bma_exec::GateInput;
use bma_sidecar::gate::{
    HTTP_DELETE, HTTP_OVERRIDE, MCP_ANY, METHOD_OVERRIDE_HEADERS, UNKNOWN_CLASS, facts_of, gate_set,
};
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
    gated_with(set, kind, method, url, class, &[])
}

/// [`gated_by`] for a call that carries the headers `header_names`.
fn gated_with(
    set: &GateSet,
    kind: &str,
    method: &str,
    url: &str,
    class: Option<&str>,
    header_names: &[String],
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
        header_names,
    };
    set.requirement(&facts_of(&input, 42))
        .map(|needed| needed.rules)
}

fn sealed(classes: &[&str]) -> GateSet {
    let classes = classes.iter().map(|class| (*class).to_owned()).collect();
    gate_set(&SignedGates::new(vec!["0".repeat(64)], classes).unwrap())
}

const API: &str = "https://api.example.com/v1/charges";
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

/// Review round 2 (B1): the deploy rule used to ask for a path segment named `deploys`, and the
/// path is the caller's text: `%64eploys`, `deploys.json` and `deploys;v=1` reach the same
/// handler upstream and matched nothing here. Now the class gates every call that is not a
/// read, as `payment` does, so no spelling of a path decides.
#[test]
fn production_deploy_gates_every_write_of_the_secret_whatever_the_path_spells() {
    let set = sealed(&["production_deploy"]);
    for path in [
        "/v1/deploys/7",
        "/v1/%64eploys",
        "/v1/deploys.json",
        "/v1/deploys;v=1",
        "/v1/de%70loys/7",
        "/v1/charges",
        "/",
    ] {
        let url = format!("https://api.example.com{path}");
        for method in ["POST", "PUT", "PATCH", "DELETE"] {
            assert!(
                gated_by(&set, "http", method, &url, None).is_some(),
                "{method} {path}"
            );
        }
        assert_eq!(gated_by(&set, "http", "GET", &url, None), None, "{path}");
    }
    assert!(gated_by(&set, "mcp_http", "POST", API, None).is_some());
    assert!(gated_by(&set, "sql", "POST", DB, Some("write")).is_some());
    assert_eq!(gated_by(&set, "sql", "POST", DB, Some("read")), None);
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
    // Not gated by this class: a write that deletes nothing, and a read.
    assert_eq!(gated_by(&set, "http", "POST", API, None), None);
    assert_eq!(gated_by(&set, "sql", "POST", DB, Some("write")), None);
    assert_eq!(gated_by(&set, "sql", "POST", DB, Some("read")), None);
}

/// Review round 2 (B2): `POST` with `X-HTTP-Method-Override: DELETE` is a delete on many
/// servers, and the gate saw a write.
#[test]
fn destroy_data_gates_a_call_that_carries_a_method_override_header() {
    let set = sealed(&["destroy_data"]);
    for name in METHOD_OVERRIDE_HEADERS {
        for method in ["POST", "GET", "PUT"] {
            let names = ["accept".to_owned(), name.to_owned()];
            assert_eq!(
                gated_with(&set, "http", method, API, None, &names),
                Some(vec![HTTP_OVERRIDE.to_owned()]),
                "{method} {name}"
            );
        }
    }
    let plain = ["accept".to_owned(), "x-request-id".to_owned()];
    assert_eq!(gated_with(&set, "http", "POST", API, None, &plain), None);
}

/// Review round 2 (B4): a class sealed on an MCP connector used to match nothing, a switch that
/// looked on and gated nothing. Every MCP message through the secret now needs a proof.
#[test]
fn destroy_data_gates_every_mcp_message_of_the_secret() {
    let set = sealed(&["destroy_data"]);
    assert_eq!(
        gated_by(&set, "mcp_http", "POST", API, None),
        Some(vec![MCP_ANY.to_owned()])
    );
    for class in ["payment", "production_deploy"] {
        assert!(
            gated_by(&sealed(&[class]), "mcp_http", "POST", API, None).is_some(),
            "{class}"
        );
    }
}

#[test]
fn a_class_no_built_in_rule_has_gates_every_call() {
    let set = sealed(&["a_class_of_a_later_build"]);
    assert_eq!(
        gated_by(&set, "http", "GET", API, None),
        Some(vec![UNKNOWN_CLASS.to_owned()])
    );
}
