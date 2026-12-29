//! What a sealed class gates on the sidecar (`gate::gate_set`): every call through the secret
//! that is not provably a read, the same for each class and each connector kind. The built-in
//! rules ask about the connection's tags, its environment and its kind, which the sidecar is
//! only told by the app: read as they are, a sealed `destroy_data` let a `POST` through whenever
//! the app said the connection was `http` (review round 3, B1).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_approval::GateSet;
use bma_canon::{RequestContext, http_request};
use bma_exec::GateInput;
use bma_exec::body_encoding::BodyEncoding;
use bma_sidecar::gate::{
    METHOD_OVERRIDE_HEADERS, UNKNOWN_CLASS, facts_of, gate_set, not_read_rule, override_rule,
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

/// [`gated_by`] for an `http` call about to send `body`.
fn gated_sending(set: &GateSet, method: &str, body: &'static [u8]) -> Option<Vec<String>> {
    gated_on(set, "http", method, API, None, &[], Some(body))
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
    gated_on(set, kind, method, url, class, header_names, None)
}

fn gated_on(
    set: &GateSet,
    kind: &str,
    method: &str,
    url: &str,
    class: Option<&str>,
    header_names: &[String],
    body: Option<&[u8]>,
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
        secrets: Vec::new(),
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
        body,
        signed_gates: None,
        header_names,
        encoding: BodyEncoding::Plain,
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
const CLASSES: [&str; 3] = ["payment", "production_deploy", "destroy_data"];

/// Review round 3 (B1): one rule for every class. Under `destroy_data` an HTTP `POST` and a SQL
/// write used to match nothing, so the kind the app wrote in the request decided what ran
/// ungated: an MCP secret sent as `http` deleted through `tools/call` with no proof.
#[test]
fn each_class_gates_every_call_that_is_not_a_read_on_every_kind() {
    for class in CLASSES {
        let set = sealed(&[class]);
        let not_read = Some(vec![not_read_rule(class)]);
        for (kind, method, sql) in [
            ("http", "POST", None),
            ("http", "PUT", None),
            ("http", "PATCH", None),
            ("http", "DELETE", None),
            ("http", "TRACE", None),
            ("mcp_http", "POST", None),
            ("mcp_http", "GET", None),
            ("sql", "POST", Some("write")),
            ("sql", "POST", Some("destructive")),
            ("sql", "POST", Some("unknown")),
            ("sql", "POST", Some("admin")),
        ] {
            let url = if kind == "sql" { DB } else { API };
            assert_eq!(
                gated_by(&set, kind, method, url, sql),
                not_read,
                "{class}: {kind} {method} {sql:?}"
            );
        }
        // What the executor itself reads as a read, and nothing else, runs without a proof.
        for method in ["GET", "HEAD"] {
            assert_eq!(gated_by(&set, "http", method, API, None), None, "{class}");
        }
        assert_eq!(gated_by(&set, "sql", "POST", DB, Some("read")), None);
    }
}

/// The path is the caller's text and decides nothing: `%64eploys`, `deploys.json` and
/// `deploys;v=1` reach the same handler upstream (review round 2, B1).
#[test]
fn no_spelling_of_a_path_decides() {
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
        assert!(
            gated_by(&set, "http", "POST", &url, None).is_some(),
            "{path}"
        );
        assert_eq!(gated_by(&set, "http", "GET", &url, None), None, "{path}");
    }
}

/// `GET` with `X-HTTP-Method-Override: POST` is a write on many servers. Review round 3 (B3):
/// only `destroy_data` had the rule, and the spelling with `_`, which CGI, WSGI and PHP stacks
/// read as the same header, matched nothing.
#[test]
fn a_call_that_carries_a_method_override_header_is_no_read_under_any_class() {
    for class in CLASSES {
        let set = sealed(&[class]);
        for name in METHOD_OVERRIDE_HEADERS {
            for spelled in [name.to_owned(), name.replace('-', "_"), name.to_uppercase()] {
                let names = ["accept".to_owned(), spelled.clone()];
                for method in ["GET", "HEAD"] {
                    assert_eq!(
                        gated_with(&set, "http", method, API, None, &names),
                        Some(vec![override_rule(class)]),
                        "{class}: {method} {spelled}"
                    );
                }
            }
        }
        let plain = ["accept".to_owned(), "x-request-id".to_owned()];
        assert_eq!(gated_with(&set, "http", "GET", API, None, &plain), None);
    }
}

/// Review round 4 (2): a safe method about to send a body is no provable read. The executor
/// refuses such a call before the gate; the gate does not rely on that.
#[test]
fn a_safe_method_that_sends_a_body_is_a_write() {
    for class in CLASSES {
        let set = sealed(&[class]);
        for method in ["GET", "HEAD", "OPTIONS"] {
            assert_eq!(
                gated_sending(&set, method, b"DELETE /x HTTP/1.1\r\nX: "),
                Some(vec![not_read_rule(class)]),
                "{class}: {method}"
            );
            assert_eq!(gated_sending(&set, method, b""), None, "{class}: {method}");
        }
    }
}

/// Every class a secret lists is named by the rules that ask for the proof.
#[test]
fn the_rule_ids_name_the_sealed_classes() {
    let set = sealed(&["payment", "destroy_data"]);
    let mut rules = gated_by(&set, "http", "POST", API, None).unwrap();
    rules.sort();
    assert_eq!(
        rules,
        [not_read_rule("destroy_data"), not_read_rule("payment")]
    );
    assert_eq!(not_read_rule("payment"), "sealed.payment.not-read");
    assert_eq!(
        override_rule("destroy_data"),
        "sealed.destroy_data.method-override"
    );
}

#[test]
fn a_class_no_built_in_rule_has_gates_every_call() {
    let set = sealed(&["a_class_of_a_later_build"]);
    assert_eq!(
        gated_by(&set, "http", "GET", API, None),
        Some(vec![UNKNOWN_CLASS.to_owned()])
    );
    assert_eq!(
        gated_by(&set, "sql", "POST", DB, Some("read")),
        Some(vec![UNKNOWN_CLASS.to_owned()])
    );
}
