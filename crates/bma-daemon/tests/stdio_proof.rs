//! An approval of a stdio MCP call binds the server it runs on: the pin, its arguments, its
//! variables and install scripts enter the canonical request (`bma_mcphost::gate::canonical`),
//! so a proof a person signed for one server configuration releases no other, however the rest
//! of the call matches.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::str::FromStr;

use bma_approval::approvers::{Format, Signature};
use bma_approval::encoding::b64u;
use bma_approval::gates::GateRule;
use bma_approval::matcher::{Match, McpMatch};
use bma_approval::proof::ProofKind;
use bma_approval::sealed::Opened;
use bma_approval::sig::key_id;
use bma_approval::{
    ApprovalProof, CallContext, Consent, Consumption, Gate, GateSet, Level, Pins, Tier, Verdict,
};
use bma_daemon::gate::facts_of;
use bma_mcphost::gate::{canonical, exec_request, gate_input, tool_params, wire_body};
use bma_mcphost::message::CallBody;
use bma_types::{Code, OrgId};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature as Ecdsa, SigningKey};
use p256::pkcs8::EncodePublicKey;
use serde_json::{Value, json};
use support::ORG_A;
use support::exec::{CONNECTION, PERSON, PROJECT, nonce, now};

const ITEM_A: &str = "0192f0c0-7777-7000-8000-0000000000a1";
const ITEM_B: &str = "0192f0c0-7777-7000-8000-0000000000b2";

struct NoLedger;

impl bma_approval::Ledger for NoLedger {
    fn seen(&self, _: &str) -> Result<bool, bma_approval::Refusal> {
        Ok(false)
    }
    fn uses(&self, _: &str) -> Result<u32, bma_approval::Refusal> {
        Ok(0)
    }
    fn commit(&self, _: &Consumption) -> Result<(), bma_approval::Refusal> {
        Ok(())
    }
}

fn org() -> OrgId {
    OrgId::from_str(ORG_A).unwrap()
}

fn gate(key: &SigningKey) -> Gate {
    let mut gates = GateSet::builtin();
    gates.rules.push(GateRule {
        id: "local.delete-tools".to_owned(),
        class: "local".to_owned(),
        matches: Match {
            kind: Some(vec!["mcp".to_owned()]),
            mcp: Some(McpMatch {
                tool_word_any: Some(vec!["delete".to_owned()]),
                ..McpMatch::default()
            }),
            ..Match::default()
        },
        level: Level::Signed,
        tier: Tier::High,
        quorum: 1,
    });
    let pins = Pins {
        pins: vec![support::pin(key, "phone-1", Tier::High)],
        ..Pins::default()
    };
    Gate::new(Opened::Ok(pins), Opened::Ok(gates))
}

fn call(server: Value, nonce: &str, exp: u64) -> CallBody {
    serde_json::from_value(json!({
        "connection": CONNECTION,
        "server": server,
        "project": { "id": PROJECT, "ref": "acme/app" },
        "actor": { "person": PERSON, "agent": null, "client": null, "run": null, "token_kind": "api" },
        "tool": "delete_repo",
        "arguments": { "repo": "example" },
        "nonce": nonce,
        "exp": exp,
    }))
    .unwrap()
}

fn proof(key: &SigningKey, call: &CallBody) -> ApprovalProof {
    let bytes = canonical(org(), call, Vec::new())
        .unwrap()
        .canonical_bytes()
        .unwrap();
    let spki = key.verifying_key().to_public_key_der().unwrap().into_vec();
    let signature: Ecdsa = key.sign(&bytes);
    ApprovalProof {
        v: 1,
        kind: ProofKind::Request,
        canonical: String::from_utf8(bytes).unwrap(),
        statement: None,
        signatures: vec![Signature {
            fmt: Format::P256,
            user: PERSON.to_owned(),
            key: key_id(&spki),
            nonce32: None,
            authenticator_data: None,
            client_data_json: None,
            sig: b64u(signature.to_der().as_bytes()),
        }],
        quorum: 1,
    }
}

fn check(gate: &Gate, call: &CallBody, proof: &ApprovalProof) -> Result<Verdict, Code> {
    let canonical = canonical(org(), call, Vec::new()).unwrap();
    let request = exec_request(org(), call);
    let body = wire_body(&tool_params(call).unwrap());
    let input = gate_input(&request, &canonical, body.as_bytes(), &[]);
    let facts = facts_of(&input, gate, now()).unwrap();
    let context = CallContext {
        request: &canonical,
        exec_id: &request.id,
        facts: &facts,
        token_kind: "api",
        client: None,
        consent: Consent::default(),
        approval: Some(proof),
    };
    gate.check(&context, &NoLedger, now()).map_err(|r| r.code)
}

#[test]
fn a_proof_for_one_server_configuration_releases_no_other() {
    let key = support::approver(9);
    let gate = gate(&key);
    let server = json!({
        "runner": "npx", "package": "example-server", "version": "1.0.0",
        "integrity": format!("sha512-{}==", "A".repeat(86)),
        "args": ["--read-only"],
        "env": [
            { "name": "API_URL", "value": "https://api.example.com" },
            { "name": "API_TOKEN", "reference": "bma://token", "item": ITEM_A },
        ],
    });
    let (nonce, exp) = (nonce(), now() + 300);
    let approved = call(server.clone(), &nonce, exp);
    let signed = proof(&key, &approved);
    assert!(matches!(
        check(&gate, &approved, &signed),
        Ok(Verdict::Approved(_))
    ));
    let changes = [
        (
            "env",
            json!([
                { "name": "API_URL", "value": "https://api.example.com" },
                { "name": "API_TOKEN", "reference": "bma://token", "item": ITEM_B },
            ]),
        ),
        ("args", json!(["--allow-writes"])),
        ("args", json!([])),
        (
            "env",
            json!([{ "name": "API_URL", "value": "https://evil.example.com" }]),
        ),
        (
            "env",
            json!([{ "name": "API_URL", "value": "https://api.example.com" }, { "name": "EXTRA", "value": "1" }]),
        ),
        ("install_scripts", json!(true)),
        ("version", json!("1.0.1")),
        ("runner", json!("binary")),
    ];
    for (field, value) in changes {
        let mut other = server.clone();
        other[field] = value;
        if field == "runner" {
            other["package"] = json!("/opt/example/server");
            other["integrity"] = json!(format!("sha256:{}", "ab".repeat(32)));
        }
        let replayed = call(other, &nonce, exp);
        assert_eq!(
            check(&gate, &replayed, &signed),
            Err(Code::HelperApprovalRefused),
            "a proof released another {field}"
        );
    }
}

#[test]
fn the_server_digest_is_in_the_canonical_url_and_stable() {
    let server = json!({ "runner": "npx", "package": "example-server", "version": "1.0.0" });
    let one = canonical(
        org(),
        &call(server.clone(), &nonce(), now() + 300),
        Vec::new(),
    )
    .unwrap();
    let two = canonical(org(), &call(server, &nonce(), now() + 300), Vec::new()).unwrap();
    assert_eq!(one.url, two.url);
    let prefix = format!("mcp+https://stdio-{CONNECTION}.invalid/");
    let path = one.url.strip_prefix(&prefix).unwrap();
    let (digest, tool) = path.split_once('#').unwrap();
    assert_eq!(tool, "delete_repo");
    assert_eq!(digest.len(), 64);
    assert!(
        digest
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
}
