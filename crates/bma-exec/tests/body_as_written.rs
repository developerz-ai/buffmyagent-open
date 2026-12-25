//! A JSON body arrives as it was written, whatever its keys are called: the server, the gate and
//! the caller have one text. Alone the body is never read and written again; in a batch a fill
//! into it does that, and changes only the member it names.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod mcp_support;

use std::sync::{Arc, Mutex};

use bma_broker::Refusal;
use bma_exec::batch::run_json;
use bma_exec::{GateCheck, GateInput, GateOutcome, Outcome, Status};
use mcp_support::{ORG, PROJECT, executor_with_gate, mcp_request, run, serve, ulid};
use serde_json::json;
use support::{BOUND_IP, Net, Pki, broker, reply};

const HOST: &str = "mcp.example.com";
const URL: &str = "https://mcp.example.com/mcp";

/// Keeps the body of every call it lets through.
#[derive(Default)]
struct Reads(Mutex<Vec<String>>);

impl GateCheck for Reads {
    fn check(&self, input: &GateInput<'_>) -> Result<GateOutcome, Refusal> {
        let body = String::from_utf8(input.body.unwrap().to_vec()).unwrap();
        self.0.lock().unwrap().push(body);
        Ok(GateOutcome::default())
    }
}

/// A `tools/call` whose arguments hold `members`, with its keys in sorted order.
fn call(members: &str) -> String {
    let params = format!(r#"{{"arguments":{{{members}}},"name":"save"}}"#);
    format!(r#"{{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{params}}}"#)
}

/// Objects under keys a JSON library may take for its own, alone and nested.
const NAMED: &str = r#""a":{"$serde_json::private::RawValue":"\"x\""},"b":[{"$serde_json::private::Number":"1"},{"$serde_json::private::RawValue":"{\"c\":1}"}]"#;

async fn world() -> (bma_exec::Executor, support::Server, Arc<Reads>) {
    let (pki, net) = (Pki::new(), Arc::new(Net::default()));
    let answer: support::Handler = Arc::new(|_| {
        let json = [("content-type", "application/json")];
        reply(200, &json, br#"{"id":"42"}"#)
    });
    let server = serve(&net, &pki, HOST, BOUND_IP, answer).await;
    let gate = Arc::new(Reads::default());
    let exec = executor_with_gate(broker(&net, &pki), gate.clone());
    (exec, server, gate)
}

fn received(server: &support::Server) -> Vec<String> {
    let requests = server.requests().into_iter();
    requests
        .map(|request| String::from_utf8(request.body).unwrap())
        .collect()
}

#[tokio::test]
async fn a_body_is_sent_as_it_was_written() {
    let (exec, server, gate) = world().await;
    let body = call(NAMED);
    let result = run(&exec, &mcp_request(URL, &[], body.as_bytes(), &[HOST])).await;
    assert_eq!(received(&server), [body.as_str()], "{result:?}");
    assert_eq!(*gate.0.lock().unwrap(), [body.as_str()]);
    assert_eq!(result.status, Status::Ok, "{result:?}");
}

#[tokio::test]
async fn a_fill_changes_only_the_member_it_names() {
    let (exec, server, gate) = world().await;
    let first = call("");
    let step = |body: &str| mcp_request(URL, &[], body.as_bytes(), &[HOST]);
    let batch = json!({
        "v": 1, "id": ulid(), "org": ORG, "project": PROJECT,
        "steps": [
            { "id": "a", "after": [], "exec": step(&first) },
            {
                "id": "b", "after": ["a"], "exec": step(&call(&format!(r#"{NAMED},"id":null"#))),
                "fills": [{ "at": "/request/body/params/arguments/id", "from": "a", "pointer": "/id" }],
            },
        ],
    });
    let result = run_json(&exec, &serde_json::to_vec(&batch).unwrap()).await;
    let filled = call(&format!(r#"{NAMED},"id":"42""#));
    let expected = [first, filled];
    assert_eq!(received(&server), expected, "{result:?}");
    assert_eq!(*gate.0.lock().unwrap(), expected);
    assert!(
        result
            .steps
            .iter()
            .all(|step| step.outcome == Outcome::Done)
    );
}
