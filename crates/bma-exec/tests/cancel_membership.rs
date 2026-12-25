//! `cancel` for one membership of a person: the calls made on the membership that ended stop, and
//! so do those that name none; the calls of the same person on another membership go on. A cancel
//! that names no membership stops all of them.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod exec_support;
mod pool_support;

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use bma_exec::check;
use bma_exec::work::{Cancel, Entered, WorkFacts, Works};
use bma_types::{Code, ConnectionId, OrgId};
use exec_support::{CONNECTION, NOW, ORG, PERSON, PROJECT, bytes, executor, http_request};
use pool_support::keep_alive;
use serde_json::{Value, json};
use support::{BOUND_IP, Net, Pki, broker};

const HOST: &str = "api.example.com";
const OTHER: &str = "0192f0c0-4444-7000-8000-0000000000aa";
const AGENT: &str = "0192f0c0-5555-7000-8000-000000000005";
const GRANT: &str = "0192f0c0-6666-7000-8000-000000000006";
const ENDED: &str = "0192f0c0-7777-7000-8000-000000000001";
const NEW: &str = "0192f0c0-7777-7000-8000-000000000002";

fn cancel(value: Value) -> Cancel {
    serde_json::from_value(value).unwrap()
}

/// A call of `person`, as `agent` when there is one, on `membership`.
fn enter(works: &Works, person: &str, agent: Option<&str>, membership: Option<&str>) -> Entered {
    works.enter(WorkFacts {
        org: OrgId::from_str(ORG).unwrap(),
        connection: ConnectionId::from_str(CONNECTION).unwrap(),
        items: Vec::new(),
        actor: agent.map_or(format!("user:{person}"), |agent| format!("agent:{agent}")),
        person: Some(person.into()),
        membership: membership.map(Into::into),
        grant: None,
        project: PROJECT.into(),
        run: None,
    })
}

#[test]
fn only_the_ended_memberships_calls_and_those_that_name_none_stop() {
    let works = Works::default();
    let ended = [
        enter(&works, PERSON, None, Some(ENDED)),
        enter(&works, PERSON, Some(AGENT), Some(ENDED)),
        enter(&works, PERSON, None, None),
    ];
    let going_on = [
        enter(&works, PERSON, None, Some(NEW)),
        enter(&works, PERSON, Some(AGENT), Some(NEW)),
        enter(&works, OTHER, None, None),
    ];
    let one = json!({ "org": ORG, "actor": format!("user:{PERSON}"), "membership": ENDED });
    assert_eq!(works.cancel(&cancel(one)), ended.len());
    for call in &ended {
        assert_eq!(call.stop.fired(), Some(Code::SecretNotGranted));
    }
    for call in &going_on {
        assert_eq!(call.stop.fired(), None);
    }
    // Named by no membership, all of the person's calls stop, and still nobody else's.
    let all = json!({ "org": ORG, "actor": format!("user:{PERSON}") });
    assert_eq!(works.cancel(&cancel(all)), ended.len() + 2);
    assert_eq!(going_on[0].stop.fired(), Some(Code::SecretNotGranted));
    assert_eq!(going_on[2].stop.fired(), None);
}

#[test]
fn a_membership_goes_with_a_person_and_nothing_else() {
    let person = format!("user:{PERSON}");
    let good = json!({ "org": ORG, "actor": person, "membership": ENDED });
    assert!(cancel(good).check().is_ok());
    assert!(
        cancel(json!({ "org": ORG, "actor": person, "membership": null }))
            .check()
            .is_ok()
    );
    for wrong in [
        json!({ "org": ORG, "membership": ENDED }),
        json!({ "org": ORG, "grant": GRANT, "membership": ENDED }),
        json!({ "org": ORG, "actor": format!("agent:{AGENT}"), "membership": ENDED }),
        json!({ "org": ORG, "actor": person, "grant": GRANT, "membership": ENDED }),
        json!({ "org": ORG, "actor": person, "membership": "not-a-uuid" }),
        json!({ "org": ORG, "actor": person, "membership": "" }),
    ] {
        let refused = cancel(wrong.clone()).check().unwrap_err();
        assert_eq!(refused.code, Code::BrokerRequestInvalid, "{wrong}");
    }
}

/// A call of [`PERSON`] on `membership`, as the app sends it.
fn call_on(membership: &Value) -> Value {
    let mut call = http_request(&format!("https://{HOST}/v1/me"), &[HOST]);
    call["actor"]["membership"] = membership.clone();
    call
}

#[test]
fn a_membership_that_is_no_uuid_is_refused_as_the_actor() {
    for (membership, admitted) in [
        (json!(ENDED), true),
        (json!(null), true),
        (json!("m"), false),
    ] {
        let request = check::parse(&bytes(&call_on(&membership))).unwrap();
        let answer = check::validate_shape(&request, NOW);
        assert_eq!(answer.is_ok(), admitted, "{membership}: {answer:?}");
        if let Err(refused) = answer {
            assert_eq!(refused.cause.as_deref(), Some("actor"));
        }
    }
}

#[tokio::test]
async fn a_running_call_on_the_new_membership_is_answered_after_the_cancel() {
    let pki = Pki::new();
    let slow = Duration::from_secs(2);
    let server = keep_alive(pki.server(&[HOST], &[b"http/1.1"]), slow).await;
    let net = Arc::new(Net::default());
    net.answer(HOST, &[&[BOUND_IP]])
        .route(BOUND_IP, server.addr);
    let exec = Arc::new(executor(broker(&net, &pki), "replica-a"));
    let run = |membership: Value, token_kind: &str| {
        let exec = exec.clone();
        let mut call = call_on(&membership);
        call["actor"]["token_kind"] = json!(token_kind);
        let call = bytes(&call);
        tokio::spawn(async move { exec.run_json(&call).await })
    };
    // An agent token that names no agent is its person's, and stops with their other calls.
    let ended = [run(json!(ENDED), "api"), run(json!(ENDED), "agent")];
    let new = run(json!(NEW), "api");
    let all_running = async {
        while server.requests() < 3 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let waited = tokio::time::timeout(Duration::from_secs(10), all_running).await;
    waited.expect("each call reaches the server");
    let one = json!({ "org": ORG, "actor": format!("user:{PERSON}"), "membership": ENDED });
    assert_eq!(exec.cancel(&cancel(one)).unwrap(), ended.len());
    for call in ended {
        let ended = call.await.unwrap();
        assert_eq!(ended.code, Some(Code::SecretNotGranted), "{ended:?}");
        assert_eq!(ended.cause.as_deref(), Some("cancelled"));
    }
    let new = new.await.unwrap();
    assert_eq!(new.http.expect("it is answered").status, 200);
}
