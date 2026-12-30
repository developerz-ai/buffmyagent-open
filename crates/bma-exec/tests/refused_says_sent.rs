//! A refused result says whether the call wrote anything upstream (`meta.sent`), and, when the
//! last request it wrote was answered, with what status (`http`, no headers and no body). `false`
//! only where it is certain: the id was new here and no request was written. A refusal before the
//! call was admitted says nothing, because an earlier delivery of the same id may have run.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod exec_support;
mod pool_support;

use std::sync::Arc;
use std::time::Duration;

use bma_broker::pool::DrainScope;
use bma_exec::work::Cancel;
use bma_exec::{ExecResult, Executor};
use bma_types::Code;
use exec_support::{NOW, ORG, PERSON, bytes, executor, http_request};
use pool_support::keep_alive;
use serde_json::{Value, json};
use support::{BOUND_IP, Net, OTHER_IP, Pki, Recorded, Server, broker, chunked, reply};

const HOST: &str = "api.example.com";
const URL: &str = "https://api.example.com/v1";
const NEXT: &str = "other.example.com";

/// What `result` says of its sending, as a caller reads it: `null` when it says nothing.
fn sent(result: &ExecResult) -> Value {
    serde_json::to_value(result).unwrap()["meta"]["sent"].clone()
}

/// The upstream's status, once it is checked that nothing else of the answer came with it.
fn status_alone(result: &ExecResult) -> Option<u16> {
    let head = result.http.as_ref()?;
    assert!(head.headers.is_empty(), "{result:?}");
    assert_eq!(head.final_url, "", "{result:?}");
    assert!(result.body.is_none(), "{result:?}");
    Some(head.status)
}

fn post(url: &str) -> Value {
    let mut call = http_request(url, &[HOST, NEXT]);
    call["request"]["method"] = json!("POST");
    call["request"]["body_b64"] = json!("e30");
    call
}

fn approved(mut call: Value) -> Value {
    call["approval"] = json!({ "proof": "made-up" });
    call
}

async fn run(exec: &Executor, call: &Value) -> ExecResult {
    exec.run_json(&bytes(call)).await
}

/// `api.example.com` answering every request with `parts`.
async fn api(net: &Net, pki: &Pki, parts: Vec<Vec<u8>>) -> Server {
    let handler: support::Handler = Arc::new(move |_: &Recorded| parts.clone());
    let server = Server::start(pki.server(&[HOST], &[b"http/1.1"]), handler).await;
    net.answer(HOST, &[&[BOUND_IP]])
        .route(BOUND_IP, server.addr);
    server
}

#[tokio::test]
async fn a_refused_first_dial_says_nothing_was_sent() {
    let pki = Pki::new();
    let other = Server::start(
        pki.server(&["else.example.com"], &[b"http/1.1"]),
        Arc::new(|_: &Recorded| reply(200, &[], b"")),
    )
    .await;
    let unknown = Arc::new(Net::default());
    let private = Arc::new(Net::default());
    private.answer(HOST, &[&["10.0.0.7"]]);
    let refusing = Arc::new(Net::default());
    refusing.answer(HOST, &[&[BOUND_IP]]);
    let wrong_name = Arc::new(Net::default());
    wrong_name
        .answer(HOST, &[&[BOUND_IP]])
        .route(BOUND_IP, other.addr);
    for (net, code) in [
        (unknown, Code::HostDns),
        (private, Code::HostPrivateAddress),
        (refusing, Code::HostUnreachable),
        (wrong_name, Code::HostTls),
    ] {
        let exec = executor(broker(&net, &pki), "replica-a");
        for call in [post(URL), approved(post(URL))] {
            let result = run(&exec, &call).await;
            assert_eq!(result.code, Some(code), "{result:?}");
            assert!(result.request_hash.is_some(), "{result:?}");
            assert_eq!(sent(&result), false, "{result:?}");
            assert_eq!(status_alone(&result), None);
        }
    }
    assert!(other.requests().is_empty());
}

#[tokio::test]
async fn an_approval_spent_on_a_call_that_never_left_is_not_a_call_that_was_sent() {
    let (pki, net) = (Pki::new(), Arc::new(Net::default()));
    let exec = executor(broker(&net, &pki), "replica-a");
    let call = approved(post(URL));
    let result = run(&exec, &call).await;
    assert_eq!(result.meta.reason.as_deref(), Some("approval_spent"));
    assert_eq!(sent(&result), false, "{result:?}");
    // Its id stays taken all the same: the approval is gone.
    let again = run(&exec, &call).await;
    assert_eq!(again.code, Some(Code::BrokerRequestReplayed));
}

#[tokio::test]
async fn a_redirect_that_fails_after_a_post_says_it_was_sent_and_answered_how() {
    let (pki, net) = (Pki::new(), Arc::new(Net::default()));
    let target = format!("https://{NEXT}/x");
    let moved = reply(302, &[("location", &target)], b"");
    let server = api(&net, &pki, moved).await;
    let exec = executor(broker(&net, &pki), "replica-a");
    // The name of the next hop does not resolve: nothing was written after the `POST`.
    let result = run(&exec, &post(URL)).await;
    assert_eq!(result.code, Some(Code::HostDns), "{result:?}");
    assert_eq!(sent(&result), true, "{result:?}");
    assert_eq!(status_alone(&result), Some(302));
    // The next hop is not bound.
    let mut unbound = post(URL);
    unbound["connection"]["hosts"] = json!([HOST]);
    let result = run(&exec, &unbound).await;
    assert_eq!(result.code, Some(Code::HostRedirectUnbound), "{result:?}");
    assert_eq!(sent(&result), true, "{result:?}");
    assert_eq!(status_alone(&result), Some(302));
    assert_eq!(server.requests().len(), 2);
}

#[tokio::test]
async fn a_request_that_got_no_answer_carries_no_status_of_the_one_before_it() {
    let (pki, net) = (Pki::new(), Arc::new(Net::default()));
    let target = format!("https://{NEXT}/x");
    // 307: the `POST` itself goes to the next server, which takes it and never answers.
    let _api = api(&net, &pki, reply(307, &[("location", &target)], b"")).await;
    let slow = keep_alive(pki.server(&[NEXT], &[b"http/1.1"]), Duration::from_secs(60)).await;
    net.answer(NEXT, &[&[OTHER_IP]]).route(OTHER_IP, slow.addr);
    let exec = executor(broker(&net, &pki), "replica-a");
    let mut call = post(URL);
    call["limits"] = json!({ "deadline_ms": 1500 });
    let result = run(&exec, &call).await;
    assert_eq!(result.code, Some(Code::HostTimeout), "{result:?}");
    assert_eq!(slow.requests(), 1, "the next server got the call");
    assert_eq!(sent(&result), true, "{result:?}");
    assert_eq!(status_alone(&result), None, "307 is not how it ended");
}

#[tokio::test]
async fn an_answer_that_cannot_be_read_carries_its_status() {
    let big = vec![b'x'; 4096];
    let cut = |status: u16| {
        let mut parts = chunked(status, &[], &[b"some"]);
        parts.truncate(2);
        parts
    };
    for (parts, limits, code, status) in [
        (
            reply(200, &[], &big),
            json!(1024),
            Code::HostResponseTooLarge,
            200,
        ),
        (
            reply(500, &[], &big),
            json!(1024),
            Code::HostResponseTooLarge,
            500,
        ),
        (
            reply(201, &[("content-encoding", "zstd")], b"x"),
            json!(null),
            Code::HostUnreachable,
            201,
        ),
        (cut(202), json!(null), Code::HostUnreachable, 202),
    ] {
        let (pki, net) = (Pki::new(), Arc::new(Net::default()));
        let _server = api(&net, &pki, parts).await;
        let exec = executor(broker(&net, &pki), "replica-a");
        let mut call = post(URL);
        call["limits"] = json!({ "max_response_bytes": limits });
        let result = run(&exec, &call).await;
        assert_eq!(result.code, Some(code), "{status}: {result:?}");
        assert_eq!(status_alone(&result), Some(status), "{result:?}");
        assert_eq!(sent(&result), true, "{result:?}");
    }
}

/// A call that waits for its place in the lane, and one that is with the upstream, both stopped by
/// the same cancel.
#[tokio::test(flavor = "multi_thread")]
async fn a_cancel_tells_a_queued_call_from_a_running_one() {
    let (pki, net) = (Pki::new(), Arc::new(Net::default()));
    let slow = keep_alive(pki.server(&[HOST], &[b"http/1.1"]), Duration::from_secs(60)).await;
    net.answer(HOST, &[&[BOUND_IP]]).route(BOUND_IP, slow.addr);
    let exec = Arc::new(executor(broker(&net, &pki), "replica-a"));
    let start = || {
        let (exec, call) = (exec.clone(), bytes(&post(URL)));
        tokio::spawn(async move { exec.run_json(&call).await })
    };
    let running: Vec<_> = (0..5).map(|_| start()).collect();
    until(|| slow.requests() == 5).await;
    let queued = start();
    until(|| exec.pools().works.running(&DrainScope::default()) == 6).await;
    let cancel: Cancel =
        serde_json::from_value(json!({ "org": ORG, "actor": format!("user:{PERSON}") })).unwrap();
    assert_eq!(exec.cancel(&cancel).unwrap(), 6);
    for call in running {
        let result = call.await.unwrap();
        assert_eq!(result.code, Some(Code::SecretNotGranted), "{result:?}");
        assert_eq!(sent(&result), true, "{result:?}");
        assert_eq!(status_alone(&result), None);
    }
    let result = queued.await.unwrap();
    assert_eq!(result.code, Some(Code::SecretNotGranted), "{result:?}");
    assert_eq!(sent(&result), false, "{result:?}");
    assert_eq!(slow.requests(), 5);
}

async fn until(ready: impl Fn() -> bool) {
    let waited = async {
        while !ready() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let waited = tokio::time::timeout(Duration::from_secs(60), waited).await;
    waited.expect("the event never happened");
}

/// The id of a replay ran before, and an expired one may have: "not sent" would be read as "never
/// ran". An answer says nothing either: `sent` is a refusal's.
#[tokio::test]
async fn a_call_that_was_not_admitted_says_nothing_and_an_answer_says_nothing() {
    let (pki, net) = (Pki::new(), Arc::new(Net::default()));
    let server = api(&net, &pki, reply(200, &[], b"ok")).await;
    let exec = executor(broker(&net, &pki), "replica-a");
    let call = post(URL);
    let answered = run(&exec, &call).await;
    assert_eq!(answered.code, None, "{answered:?}");
    assert!(answered.meta.is_empty(), "{answered:?}");
    let mut expired = post(URL);
    expired["exp"] = json!(NOW);
    for (call, code) in [
        (call, Code::BrokerRequestReplayed),
        (expired, Code::BrokerRequestExpired),
    ] {
        let result = run(&exec, &call).await;
        assert_eq!(result.code, Some(code), "{result:?}");
        assert_eq!(sent(&result), Value::Null, "{result:?}");
    }
    assert_eq!(server.requests().len(), 1);
}

/// The same code stands for the call's own body and for the upstream's: `side` tells them apart.
#[tokio::test]
async fn a_body_of_the_callers_own_over_the_cap_says_whose_it_is() {
    let (pki, net) = (Pki::new(), Arc::new(Net::default()));
    let exec = executor(broker(&net, &pki), "replica-a");
    let mut call = post(URL);
    call["limits"] = json!({ "request_body_bytes": 1 });
    let result = run(&exec, &call).await;
    assert_eq!(result.code, Some(Code::HostResponseTooLarge), "{result:?}");
    let meta = serde_json::to_value(&result.meta).unwrap();
    assert_eq!(meta["side"], "request", "{result:?}");
    assert_eq!(meta["sent"], false, "{result:?}");
}
