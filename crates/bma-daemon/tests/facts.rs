//! The facts a helper's gate reads: kind from the connection, the MCP tool from the body it will
//! send, and nothing invented for what it cannot see.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_approval::Gate;
use bma_approval::sealed::Opened;
use bma_canon::{RequestContext, http_request};
use bma_daemon::gate::facts_of;
use bma_exec::GateInput;
use bma_exec::body_encoding::BodyEncoding;
use serde_json::{Value, json};
use support::ORG_A;
use support::exec::{CONNECTION, PERSON, PROJECT, nonce, now, ulid};

fn exec_request(kind: &str, method: &str, body: Option<Value>) -> bma_exec::ExecRequest {
    let body_b64 = body.map(|b| URL_SAFE_NO_PAD.encode(b.to_string()));
    let call = json!({
        "v": 1, "id": ulid(), "org": ORG_A,
        "project": { "id": PROJECT, "ref": "acme/app" },
        "actor": { "person": PERSON, "agent": null, "client": null, "run": null, "token_kind": "api" },
        "connection": { "id": CONNECTION, "kind": kind, "hosts": ["mcp.example.com"] },
        "request": { "method": method, "url": "https://mcp.example.com/mcp", "headers": [], "body_b64": body_b64 },
        "nonce": nonce(), "exp": now() + 300
    });
    bma_exec::parse(&serde_json::to_vec(&call).unwrap()).unwrap()
}

fn facts_for(request: &bma_exec::ExecRequest, method: &str) -> bma_approval::Facts {
    let decoded = request.request["body_b64"]
        .as_str()
        .map(|text| URL_SAFE_NO_PAD.decode(text).unwrap())
        .unwrap_or_default();
    let body = decoded.as_slice();
    let context = RequestContext {
        org: ORG_A.into(),
        project: PROJECT.into(),
        connection: CONNECTION.into(),
        actor: format!("user:{PERSON}"),
        run: None,
        nonce: request.nonce.clone(),
        exp: request.exp,
        secrets: Vec::new(),
    };
    let canonical =
        http_request(&context, method, "https://mcp.example.com/mcp", &[], body).unwrap();
    let input = GateInput {
        request,
        canonical: &canonical,
        tags: &[],
        consent: &request.consent,
        approval: None,
        sql_class: None,
        list_hash: None,
        body: Some(body),
        signed_gates: None,
        header_names: &[],
        encoding: BodyEncoding::Plain,
    };
    let gate = Gate::new(Opened::Missing, Opened::Missing);
    facts_of(&input, &gate, 1).unwrap()
}

#[test]
fn an_mcp_http_call_is_kind_mcp_with_its_tool() {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "delete_repo" } });
    let request = exec_request("mcp_http", "POST", Some(body));
    let facts = facts_for(&request, "POST");
    assert_eq!(facts.kind, "mcp");
    assert_eq!(facts.effect, "write");
    assert_eq!(facts.mcp_tool.as_deref(), Some("delete_repo"));
    assert_eq!(facts.http.unwrap().host, "mcp.example.com");
    // Not a tool call: no tool.
    let listing = exec_request(
        "mcp_http",
        "POST",
        Some(json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" })),
    );
    assert_eq!(facts_for(&listing, "POST").mcp_tool, None);
}

#[test]
fn an_http_call_is_kind_http_and_unseen_facts_stay_empty() {
    let request = exec_request("http", "GET", None);
    let facts = facts_for(&request, "GET");
    assert_eq!(
        (facts.kind.as_str(), facts.effect.as_str()),
        ("http", "read")
    );
    assert_eq!(facts.mcp_tool, None);
    let connection = facts.connection.unwrap();
    assert!(connection.tags.is_empty());
    assert_eq!(connection.environment, "unknown");
}

/// Review round 4 (2): a safe method about to send a body is no provable read.
#[test]
fn a_safe_method_that_sends_a_body_is_a_write() {
    for method in ["GET", "HEAD", "OPTIONS"] {
        let request = exec_request("http", method, Some(json!({ "delete": "everything" })));
        assert_eq!(facts_for(&request, method).effect, "write", "{method}");
        let bare = exec_request("http", method, None);
        assert_eq!(facts_for(&bare, method).effect, "read", "{method}");
    }
}

#[test]
fn an_s3_presign_overwrite_is_a_delete_on_a_helper() {
    let link = |method: &str, overwrite: bool| {
        let upload = method == "PUT";
        let call = json!({
            "v": 1, "id": ulid(), "org": ORG_A,
            "project": { "id": PROJECT, "ref": "acme/app" },
            "actor": { "person": PERSON, "agent": null, "client": null, "run": null, "token_kind": "api" },
            "connection": {
                "id": CONNECTION, "kind": "s3_presign", "hosts": ["s3.example.com"],
                "s3": { "endpoint": "s3.example.com", "bucket": "files", "path_style": true, "create_only_enforced": true }
            },
            "request": {
                "method": method, "bucket": "files", "key": "a.txt", "minutes": 5,
                "content_type": upload.then_some("text/plain"), "content_length": upload.then_some(1),
                "overwrite": overwrite
            },
            "nonce": nonce(), "exp": now() + 300
        });
        bma_exec::parse(&serde_json::to_vec(&call).unwrap()).unwrap()
    };
    for (method, overwrite, effect) in [
        ("GET", false, "read"),
        ("PUT", false, "write"),
        ("PUT", true, "delete"),
    ] {
        let facts = facts_for(&link(method, overwrite), method);
        assert_eq!(
            (facts.kind.as_str(), facts.effect.as_str()),
            ("http", effect),
            "{method} {overwrite}"
        );
    }
}
