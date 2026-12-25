//! The exec message is strict: an unknown field, another version, a missing field, a replayed
//! or expired request are refused before anything is resolved or dialed.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod exec_support;

use std::sync::Arc;

use bma_exec::gate_facts::token_kind;
use bma_exec::{Status, check};
use bma_types::Code;
use exec_support::{CONNECTION, NOW, PERSON, bytes, executor, http_request};
use serde_json::{Value, json};
use support::{Net, Pki, broker};

const AGENT: &str = "0192f0c0-5555-7000-8000-000000000005";

fn exec_on_nothing() -> (bma_exec::Executor, Arc<Net>) {
    let net = Arc::new(Net::default());
    (executor(broker(&net, &Pki::new()), "replica-a"), net)
}

fn request() -> Value {
    http_request("https://api.example.com/", &["api.example.com"])
}

async fn code_of(exec: &bma_exec::Executor, request: &Value) -> Option<Code> {
    exec.run_json(&bytes(request)).await.code
}

#[tokio::test]
async fn an_unknown_top_level_field_is_refused() {
    let (exec, net) = exec_on_nothing();
    let mut message = request();
    message["extra"] = json!(true);
    let result = exec.run_json(&bytes(&message)).await;
    assert_eq!(result.code, Some(Code::BrokerRequestInvalid));
    assert_eq!(result.status, Status::Refused);
    // The id is echoed when it reads as one, so the caller can match the answer.
    assert_eq!(result.id, message["id"].as_str().unwrap());
    assert!(net.dialed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_unknown_nested_field_is_refused() {
    let (exec, _) = exec_on_nothing();
    for path in ["connection", "actor", "project", "limits", "request"] {
        let mut message = request();
        message[path]["sneaky"] = json!("x");
        // `request` is parsed by its kind, as strictly as the rest.
        assert_eq!(
            code_of(&exec, &message).await,
            Some(Code::BrokerRequestInvalid),
            "{path}"
        );
    }
}

#[tokio::test]
async fn another_version_is_unsupported_even_with_new_fields() {
    let (exec, _) = exec_on_nothing();
    let mut message = request();
    message["v"] = json!(2);
    message["field_of_v2"] = json!({});
    assert_eq!(
        code_of(&exec, &message).await,
        Some(Code::HelperUnsupported)
    );
    message.as_object_mut().unwrap().remove("v");
    assert_eq!(
        code_of(&exec, &message).await,
        Some(Code::HelperUnsupported)
    );
}

#[tokio::test]
async fn a_missing_nonce_or_a_bad_shape_is_refused() {
    let (exec, _) = exec_on_nothing();
    let mut message = request();
    message.as_object_mut().unwrap().remove("nonce");
    assert_eq!(
        code_of(&exec, &message).await,
        Some(Code::BrokerRequestInvalid)
    );
    for (field, value) in [
        ("nonce", json!("short")),
        ("id", json!("not-a-ulid")),
        ("org", json!("ORG")),
    ] {
        let mut message = request();
        message[field] = value;
        assert_eq!(
            code_of(&exec, &message).await,
            Some(Code::BrokerRequestInvalid),
            "{field}"
        );
    }
    assert_eq!(
        exec.run_json(b"{not json").await.code,
        Some(Code::BrokerRequestInvalid)
    );
}

#[tokio::test]
async fn a_replayed_id_is_refused() {
    let (exec, _) = exec_on_nothing();
    let message = request();
    let first = exec.run_json(&bytes(&message)).await;
    assert_ne!(first.code, Some(Code::BrokerRequestReplayed));
    let second = exec.run_json(&bytes(&message)).await;
    assert_eq!(second.code, Some(Code::BrokerRequestReplayed));
}

#[tokio::test]
async fn an_expired_request_is_refused_and_not_recorded() {
    let (exec, _) = exec_on_nothing();
    let mut message = request();
    message["exp"] = json!(NOW);
    assert_eq!(
        code_of(&exec, &message).await,
        Some(Code::BrokerRequestExpired)
    );
    message["exp"] = json!(NOW + 60);
    assert_ne!(
        code_of(&exec, &message).await,
        Some(Code::BrokerRequestReplayed)
    );
}

#[tokio::test]
async fn bulk_egress_and_proxy_are_never_silently_ignored() {
    let (exec, net) = exec_on_nothing();
    let proxy = json!({
        "id": CONNECTION, "kind": "http_connect", "host": "proxy.example.com", "port": 8443,
        "tls_to_proxy": true, "secret": null, "params": {}, "fallback_direct": false
    });
    let cases = [
        (
            "egress",
            json!({ "mode": "byo" }),
            None,
            Code::BrokerRequestInvalid,
        ),
        (
            "egress",
            json!({ "mode": "relay" }),
            None,
            Code::HelperUnsupported,
        ),
        // The sidecar never runs a call meant for the person's own machine.
        (
            "egress",
            json!({ "mode": "helper" }),
            None,
            Code::HelperUnsupported,
        ),
        // Mode proxy without a proxy, and a proxy under a mode that does not use it.
        (
            "egress",
            json!({ "mode": "proxy" }),
            None,
            Code::BrokerRequestInvalid,
        ),
        (
            "egress",
            json!({ "mode": "cloud" }),
            Some(proxy.clone()),
            Code::BrokerRequestInvalid,
        ),
        ("proxy", proxy.clone(), None, Code::BrokerRequestInvalid),
    ];
    for (field, value, proxy, code) in cases {
        let mut message = request();
        message[field] = value;
        if let Some(proxy) = proxy {
            message["proxy"] = proxy;
        }
        assert_eq!(code_of(&exec, &message).await, Some(code), "{message}");
    }
    // Slice 19 reads `bulk` strictly: a shape it does not know is malformed, not ignored.
    let mut message = request();
    message["bulk"] = json!({ "mode": "byo" });
    assert_eq!(
        code_of(&exec, &message).await,
        Some(Code::BrokerRequestInvalid)
    );
    assert!(net.dialed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_proxy_id_that_is_not_a_uuid_is_refused_before_anything_is_dialed() {
    let (exec, net) = exec_on_nothing();
    let long = "0".repeat(4096);
    let ids = [
        "proxy-a",
        "",
        "0192F0C0-3333-7000-8000-000000000003",
        "0192f0c0-3333-7000-8000-0000000000031",
        "0192f0c0+3333-7000-8000-000000000003",
        long.as_str(),
    ];
    for id in ids {
        let mut message = request();
        message["egress"] = json!({ "mode": "proxy" });
        message["proxy"] = json!({
            "id": id, "kind": "http_connect", "host": "proxy.example.com", "port": 8443,
            "tls_to_proxy": true, "secret": null, "params": {}, "fallback_direct": false
        });
        let result = exec.run_json(&bytes(&message)).await;
        assert_eq!(result.code, Some(Code::BrokerRequestInvalid), "{id}");
        assert_eq!(result.cause.as_deref(), Some("proxy.id"), "{id}");
    }
    assert!(net.dialed.lock().unwrap().is_empty());
}

/// The request of `person` and `agent`, asked with a token of `kind`.
fn asked_by(person: Option<&str>, agent: Option<&str>, kind: &str) -> Value {
    let mut message = request();
    message["actor"]["person"] = json!(person);
    message["actor"]["agent"] = json!(agent);
    message["actor"]["token_kind"] = json!(kind);
    message
}

const KINDS: [&str; 3] = ["client", "api", "agent"];

#[tokio::test]
async fn an_actor_that_names_nobody_is_refused() {
    for kind in KINDS {
        for (person, agent) in [
            (None, None),
            (Some("not-a-uuid"), None),
            (None, Some("not-a-uuid")),
            (Some(PERSON), Some("not-a-uuid")),
        ] {
            let (exec, net) = exec_on_nothing();
            let result = exec.run_json(&bytes(&asked_by(person, agent, kind))).await;
            assert_eq!(
                (result.code, result.cause.as_deref()),
                (Some(Code::BrokerRequestInvalid), Some("actor")),
                "{kind} {person:?} {agent:?}"
            );
            assert!(net.dialed.lock().unwrap().is_empty());
        }
    }
}

/// The agent when one is named, else the person: the kind of token does not decide it. An agent
/// token need not belong to an agent definition; its calls are its person's, and stay an
/// agent's to a gate.
#[test]
fn the_actor_is_the_agent_else_the_person_for_every_kind_of_token() {
    for kind in KINDS {
        for (agent, actor) in [
            (None, format!("user:{PERSON}")),
            (Some(AGENT), format!("agent:{AGENT}")),
        ] {
            let message = bytes(&asked_by(Some(PERSON), agent, kind));
            let request = check::parse(&message).unwrap();
            let context = check::context(&request, Vec::new());
            assert_eq!(context.unwrap().actor, actor, "{kind}");
            assert_eq!(token_kind(request.actor.token_kind), kind);
        }
    }
}
