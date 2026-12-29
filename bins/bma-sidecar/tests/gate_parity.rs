//! The sidecar's gate reads a call as the helper's does (`bma_exec::gate_facts`), over a grid of
//! calls. Two differences: the MCP tool name, which the sidecar does not read because no
//! built-in rule does, and a link that reads, which is a write under a sealed gate class.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_approval::Gate;
use bma_approval::sealed::Opened;
use bma_canon::{RequestContext, http_request};
use bma_exec::GateInput;
use bma_exec::body_encoding::BodyEncoding;
use bma_sidecar::testing::{AGENT, CONNECTION, PROJECT};
use serde_json::json;

const ORG: &str = "0b9f3a52-6c1d-4e0f-8a7b-1c2d3e4f5a6b";
const BODY: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"drop"}}"#;

/// The request of a link that allows `method` on one object.
fn link(method: &str) -> serde_json::Value {
    json!({ "method": method, "bucket": "b", "key": "k", "minutes": 5 })
}

#[test]
fn the_sidecar_and_the_helper_read_the_same_facts() {
    let urls = [
        "https://api.example.com/v1/deploys/7?x=1#frag",
        "https://API.example.com",
        "https://api.example.com:8443/a%2Fb/",
    ];
    let gate = Gate::new(Opened::Missing, Opened::Missing);
    let mut compared = 0;
    for kind in ["http", "mcp_http", "sql", "s3_presign"] {
        for method in ["GET", "POST", "DELETE", "PATCH"] {
            for url in urls {
                for class in [None, Some("read"), Some("destructive"), Some("unknown")] {
                    for (token_kind, tainted) in
                        [("agent", false), ("api", true), ("client", false)]
                    {
                        let call = json!({
                            "v": 1, "id": "01000000000000000000000001", "org": ORG,
                            "project": { "id": PROJECT, "ref": "acme/web" },
                            "actor": {
                                "person": AGENT, "agent": AGENT, "client": null, "run": null,
                                "token_kind": token_kind
                            },
                            "connection": { "id": CONNECTION, "kind": kind, "hosts": [] },
                            "request": match kind {
                                "s3_presign" => link(method),
                                _ => json!({}),
                            },
                            "session_tainted": tainted,
                            "nonce": URL_SAFE_NO_PAD.encode([7u8; 16]),
                            "exp": 2_000_000_000u64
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
                        let Ok(canonical) = http_request(&context, method, url, &[], BODY) else {
                            continue;
                        };
                        let tags = ["payments".to_owned(), "production".to_owned()];
                        let input = GateInput {
                            request: &request,
                            canonical: &canonical,
                            tags: &tags,
                            consent: &request.consent,
                            approval: None,
                            sql_class: class,
                            list_hash: None,
                            body: Some(BODY),
                            signed_gates: None,
                            header_names: &[],
                            encoding: BodyEncoding::Plain,
                        };
                        let ours = bma_sidecar::gate::facts_of(&input, 42);
                        let mut theirs = bma_daemon::gate::facts_of(&input, &gate, 42).unwrap();
                        theirs.mcp_tool = None;
                        if kind == "s3_presign" && method == "GET" {
                            assert_eq!(theirs.effect, "read");
                            theirs.effect = "write".to_owned();
                        }
                        assert_eq!(ours, theirs, "{kind} {method} {url} {class:?}");
                        compared += 1;
                    }
                }
            }
        }
    }
    assert!(compared >= 100, "{compared} calls compared");
}
