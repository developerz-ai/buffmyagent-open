//! A stdio MCP call (`bma-mcphost`'s `mcp.call`) through the helper's facts and gate: it is kind
//! `mcp`, its tool is read from the `params` the server will be sent, and a rule on a tool word
//! refuses it without a proof.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::str::FromStr;

use bma_approval::gates::GateRule;
use bma_approval::matcher::{Match, McpMatch};
use bma_approval::sealed::Opened;
use bma_approval::{CallContext, Consent, Consumption, Gate, GateSet, Level, Pins, Tier, Verdict};
use bma_daemon::gate::facts_of;
use bma_mcphost::gate::{canonical, exec_request, gate_input, tool_params, wire_body};
use bma_mcphost::message::CallBody;
use bma_types::{Code, OrgId};
use serde_json::json;
use support::ORG_A;
use support::exec::{CONNECTION, PERSON, PROJECT, nonce, now};

fn call(tool: &str) -> CallBody {
    serde_json::from_value(json!({
        "connection": CONNECTION,
        "server": { "runner": "npx", "package": "example-server", "version": "1.0.0" },
        "project": { "id": PROJECT, "ref": "acme/app" },
        "actor": { "person": PERSON, "agent": null, "client": null, "run": null, "token_kind": "api" },
        "tool": tool,
        "arguments": { "repo": "example" },
        "nonce": nonce(),
        "exp": now() + 300,
    }))
    .unwrap()
}

/// Nothing is ever consumed here: no proof is sent.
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

fn delete_gate() -> Gate {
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
    Gate::new(Opened::Ok(Pins::default()), Opened::Ok(gates))
}

fn verdict(tool: &str) -> (bma_approval::Facts, Result<Verdict, bma_approval::Refusal>) {
    tagged_verdict(tool, &[])
}

/// The verdict of `tool` with the call's secrets sealed with `tags`.
fn tagged_verdict(
    tool: &str,
    tags: &[String],
) -> (bma_approval::Facts, Result<Verdict, bma_approval::Refusal>) {
    let org = OrgId::from_str(ORG_A).unwrap();
    let call = call(tool);
    let canonical = canonical(org, &call, Vec::new()).unwrap();
    let request = exec_request(org, &call);
    let params = tool_params(&call).unwrap();
    let body = wire_body(&params);
    let input = gate_input(&request, &canonical, body.as_bytes(), tags);
    let facts = facts_of(&input, &delete_gate(), now()).unwrap();
    let context = CallContext {
        request: &canonical,
        exec_id: &request.id,
        facts: &facts,
        token_kind: "api",
        client: None,
        consent: Consent::default(),
        approval: None,
    };
    let verdict = delete_gate().check(&context, &NoLedger, now());
    (facts, verdict)
}

#[test]
fn a_stdio_call_is_kind_mcp_with_the_tool_it_will_send() {
    let (facts, verdict) = verdict("list_repos");
    assert_eq!(facts.kind, "mcp");
    assert_eq!(facts.effect, "write");
    assert_eq!(facts.mcp_tool.as_deref(), Some("list_repos"));
    assert_eq!(verdict.unwrap(), Verdict::Ungated);
}

#[test]
fn a_gated_tool_word_on_a_stdio_call_is_refused_without_a_proof() {
    let (facts, verdict) = verdict("delete_repo");
    assert_eq!(facts.mcp_tool.as_deref(), Some("delete_repo"));
    assert_eq!(verdict.unwrap_err().code, Code::HelperApprovalRefused);
}

#[test]
fn a_secret_sealed_as_payments_gates_a_stdio_call_without_a_proof() {
    let (_, verdict) = tagged_verdict("list_repos", &["payments".to_owned()]);
    assert_eq!(verdict.unwrap_err().code, Code::HelperApprovalRefused);
}
