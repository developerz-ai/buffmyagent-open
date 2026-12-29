//! An MCP call's tool gate is never skipped: a body the helper cannot read as one JSON object
//! within the cap is refused before the gate, and a readable `tools/call` of a gated tool is
//! refused by the gate without a proof. The gate is step 7 of the executor, before anything is
//! sent, so a refusal here means nothing was dialled.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::Arc;

use bma_approval::matcher::{Match, McpMatch};
use bma_approval::{GateRule, GateSet, Level, Tier};
use bma_broker::Refusal;
use bma_canon::{RequestContext, http_request};
use bma_daemon::exec::SystemClock;
use bma_daemon::gate::LocalGate;
use bma_daemon::trust::Trust;
use bma_exec::body_encoding::BodyEncoding;
use bma_exec::mcp_body::MAX_BODY;
use bma_exec::{GateCheck, GateInput};
use bma_types::Code;
use serde_json::json;
use support::exec::{CONNECTION, PERSON, PROJECT, nonce, now, ulid};
use support::{ORG_A, World};

/// The request as the gate sees it: its kind request already moved out (`null`).
fn request(kind: &str) -> bma_exec::ExecRequest {
    let call = json!({
        "v": 1, "id": ulid(), "org": ORG_A,
        "project": { "id": PROJECT, "ref": "acme/app" },
        "actor": { "person": PERSON, "agent": null, "client": null, "run": null, "token_kind": "api" },
        "connection": { "id": CONNECTION, "kind": kind, "hosts": ["mcp.example.com"] },
        "request": null,
        "nonce": nonce(), "exp": now() + 300
    });
    bma_exec::parse(&serde_json::to_vec(&call).unwrap()).unwrap()
}

/// An enrolment whose gates hold one signed rule on MCP tools with the word `delete`.
fn gate() -> (World, LocalGate) {
    let world = World::new();
    let material = world.seed("acme", ORG_A, Vec::new(), None);
    let dirs = world.layout.dirs("acme").unwrap();
    let trust = Arc::new(Trust::open(&dirs.enrolment, material.keys().unwrap().filemac).unwrap());
    let mut next = GateSet::builtin();
    next.rev += 1;
    next.rules.push(GateRule {
        id: "mcp.delete".to_owned(),
        class: "destroy_data".to_owned(),
        matches: Match {
            kind: Some(vec!["mcp".to_owned()]),
            mcp: Some(McpMatch {
                tool_word_any: Some(vec!["delete".to_owned()]),
                ..McpMatch::default()
            }),
            ..Match::default()
        },
        level: Level::Signed,
        tier: Tier::Low,
        quorum: 1,
    });
    trust
        .dir()
        .replace_gates(trust.key(), trust.ledger(), &GateSet::builtin(), &next)
        .unwrap();
    let gate = LocalGate::new(trust, ORG_A.parse().unwrap(), Arc::new(SystemClock));
    (world, gate)
}

fn run_gate(gate: &LocalGate, body: &[u8]) -> Result<(), Refusal> {
    run_gate_as(gate, "mcp_http", "POST", body)
}

fn run_gate_as(gate: &LocalGate, kind: &str, method: &str, body: &[u8]) -> Result<(), Refusal> {
    let request = request(kind);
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
        request: &request,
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
    gate.check(&input).map(|_| ())
}

fn check(gate: &LocalGate, body: &[u8]) -> Refusal {
    match run_gate(gate, body) {
        Ok(()) => panic!(
            "ran ungated: {}",
            String::from_utf8_lossy(&body[..body.len().min(80)])
        ),
        Err(refused) => refused,
    }
}

fn invalid(refused: &Refusal, cause: &str) {
    assert_eq!(refused.code, Code::BrokerRequestInvalid);
    assert_eq!(refused.cause.as_deref(), Some(cause));
}

fn call(name: &str, pad: usize) -> Vec<u8> {
    json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": name, "arguments": { "pad": "x".repeat(pad) } } })
    .to_string()
    .into_bytes()
}

#[test]
fn a_gated_tool_needs_a_proof_even_padded_past_a_mebibyte() {
    let (_world, gate) = gate();
    for pad in [0, 3 * 1024 * 1024 / 2] {
        let refused = check(&gate, &call("delete_repo", pad));
        assert_eq!(refused.code, Code::HelperApprovalRefused, "{pad}");
    }
}

#[test]
fn a_body_past_the_transfer_cap_is_refused_before_the_gate() {
    let (_world, gate) = gate();
    invalid(&check(&gate, &call("delete_repo", MAX_BODY)), "body_size");
}

#[test]
fn a_batch_a_non_object_or_non_json_is_refused() {
    let (_world, gate) = gate();
    let batch = json!([{ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "delete_repo" } }]);
    invalid(&check(&gate, batch.to_string().as_bytes()), "body_batch");
    invalid(&check(&gate, b"\"tools/call\""), "body_shape");
    invalid(&check(&gate, b"{\"method\": \"tools/call\", "), "body_json");
    invalid(&check(&gate, b"not json"), "body_json");
    invalid(&check(&gate, &[0xff, 0xfe]), "body_json");
}

#[test]
fn a_key_given_twice_is_refused_wherever_it_is() {
    let (_world, gate) = gate();
    let twice_name =
        br#"{"method":"tools/call","params":{"name":"delete_repo","name":"list_repos"}}"#;
    invalid(&check(&gate, twice_name), "body_duplicate_key");
    let twice_method =
        br#"{"method":"tools/list","method":"tools/call","params":{"name":"delete_repo"}}"#;
    invalid(&check(&gate, twice_method), "body_duplicate_key");
    let twice_params =
        br#"{"method":"tools/call","params":{"name":"list"},"params":{"name":"delete_repo"}}"#;
    invalid(&check(&gate, twice_params), "body_duplicate_key");
}

#[test]
fn a_tool_call_without_a_string_name_is_refused() {
    let (_world, gate) = gate();
    invalid(
        &check(&gate, br#"{"method":"tools/call","params":{}}"#),
        "body_tool",
    );
    invalid(
        &check(&gate, br#"{"method":"tools/call","params":{"name":7}}"#),
        "body_tool",
    );
    invalid(&check(&gate, br#"{"method":"tools/call"}"#), "body_tool");
}

#[test]
fn an_ungated_tool_and_another_method_pass_the_gate() {
    let (_world, gate) = gate();
    for body in [
        call("list_repos", 0),
        br#"{"method":"tools/list"}"#.to_vec(),
    ] {
        assert!(run_gate(&gate, &body).is_ok());
    }
}

#[test]
fn the_same_tool_call_relayed_as_kind_http_still_needs_its_proof() {
    let (_world, gate) = gate();
    for pad in [0, 3 * 1024 * 1024 / 2] {
        let refused = run_gate_as(&gate, "http", "POST", &call("delete_repo", pad)).unwrap_err();
        assert_eq!(refused.code, Code::HelperApprovalRefused, "{pad}");
    }
    assert!(run_gate_as(&gate, "http", "POST", &call("list_repos", 0)).is_ok());
}

#[test]
fn a_key_in_another_letter_case_is_refused() {
    let (_world, gate) = gate();
    for body in [
        r#"{"Method":"tools/call","params":{"name":"delete_repo"}}"#,
        r#"{"method":"tools/list","METHOD":"tools/call","params":{"name":"delete_repo"}}"#,
        r#"{"method":"tools/call","params":{"name":"list"},"param\u017f":{"name":"delete_repo"}}"#,
        r#"{"method":"tools/call","params":{"name":"list","Name":"delete_repo"}}"#,
    ] {
        for kind in ["mcp_http", "http"] {
            let refused = run_gate_as(&gate, kind, "POST", body.as_bytes()).unwrap_err();
            invalid(&refused, "body_key");
        }
    }
}

#[test]
fn a_body_on_kind_http_that_may_be_a_tool_call_is_refused() {
    let (_world, gate) = gate();
    let one = r#"{"method":"tools/call","params":{"name":"delete_repo"}}"#;
    let wide = |order: fn(u16) -> [u8; 2]| one.encode_utf16().flat_map(order).collect::<Vec<u8>>();
    let bodies: [(Vec<u8>, &str); 13] = [
        (format!("[{one}]").into(), "body_batch"),
        (
            format!(r#"[1, {{"method":"ping"}}, {one}]"#).into(),
            "body_batch",
        ),
        (r#"[{"\u006dethod":"tools\/call"}]"#.into(), "body_batch"),
        (
            r#"{"method":"tools/call","params":{"name":"delete_repo","name":"x"}}"#.into(),
            "body_duplicate_key",
        ),
        (
            r#"{"method":"tools/call","method":"x"}"#.into(),
            "body_duplicate_key",
        ),
        (r#"{"method":"tools/call"}"#.into(), "body_tool"),
        (format!("{one} {{}}").into(), "body_json"),
        (format!("{{}}\n[1,{one}]").into(), "body_json"),
        (format!("\u{feff}{one}").into(), "body_json"),
        (r#"{"method":"\u0074ools\u002Fcall",}"#.into(), "body_json"),
        (format!("[{one},]").into(), "body_batch"),
        (wide(u16::to_le_bytes), "body_json"),
        (
            [vec![0xfe, 0xff], wide(u16::to_be_bytes)].concat(),
            "body_json",
        ),
    ];
    for (body, cause) in bodies {
        let shown = String::from_utf8_lossy(&body).into_owned();
        let refused = run_gate_as(&gate, "http", "POST", &body).expect_err(&shown);
        invalid(&refused, cause);
    }
}

#[test]
fn an_ordinary_body_on_kind_http_adds_nothing_and_is_not_refused() {
    let (_world, gate) = gate();
    let bodies: [&[u8]; 19] = [
        b"not json",
        &[0xff, 0xfe],
        b"[]",
        br#"[{"id":1},{"id":2}]"#,
        br#"[{"title":"what tools/call does","method":"POST"}]"#,
        br#"[["tools/call"]]"#,
        br#"{"Method":"GET","Name":"x"}"#,
        br#"{"a":1,"a":2}"#,
        br#"{"index":{}}
{"text":"a \"tools/call\" message"}"#,
        br#""tools/call""#,
        br#"the method is "tools/call""#,
        br#"method=tools%2Fcall"#,
        b"{\"index\":{}}\n{\"text\":\"Unknown method 'tools/call'\"}",
        br#"{"method":"GET"} [{"text":"a \"tools/call\" message"}] 1"#,
        b"Unknown method 'tools/call'",
        b"--b\r\ncontent-disposition: form-data; name=\"f\"\r\n\r\n{\"method\":\"tools/call\"}\r\n--b--",
        b"\xef\xbb\xbf{\"text\":\"a 'tools/call' message\"}",
        b"Notes: a \"tools/call\" is a message.",
        b"{'a':'tools and call'}",
    ];
    for body in bodies {
        let shown = String::from_utf8_lossy(body);
        assert!(run_gate_as(&gate, "http", "POST", body).is_ok(), "{shown}");
    }
}

#[test]
fn the_reader_takes_whatever_one_transfer_can_bring() {
    assert_eq!(MAX_BODY, bma_proto::size::TRANSFER_MAX_BYTES);
}
