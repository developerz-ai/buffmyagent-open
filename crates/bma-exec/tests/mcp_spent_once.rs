//! Review round 4 (3): once a call's approval is spent, its exchange is written to the upstream
//! at most once. A session error (`404`, `400`) or a `401` that would send the same bytes again
//! is answered as a refusal with `approval_spent` instead, after the executor opened a session
//! or refreshed the token for the next call; a call without an approval keeps the resend. Evidence: how often the caller's body reached the upstream.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod mcp_support;
mod oauth_provider;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use bma_exec::{ExecResult, Status};
use bma_types::Code;
use mcp_support::{executor, mcp_request, run, serve};
use oauth_provider::{ACCESS_2, Provider, World, call};
use serde_json::{Value, json};
use support::{BOUND_IP, Net, Pki, Recorded, Server, broker, reply};

const HOST: &str = "mcp.example.com";
const URL: &str = "https://mcp.example.com/mcp";
const INITIALIZE: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
const CALL: &[u8] =
    br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_repo"}}"#;

/// A stateful upstream: each `initialize` names a new session and ends the one before; any
/// other message needs the live one (`400` without an id, `404` with a dead one).
#[derive(Default)]
struct Sessions {
    live: Mutex<Option<String>>,
    opened: Mutex<u32>,
}

impl Sessions {
    fn expire(&self) {
        *self.live.lock().unwrap() = None;
    }

    fn handler(self: &Arc<Self>) -> support::Handler {
        let sessions = self.clone();
        Arc::new(move |recorded: &Recorded| {
            let body = String::from_utf8_lossy(&recorded.body);
            if body.contains("\"initialize\"") {
                let mut opened = sessions.opened.lock().unwrap();
                *opened += 1;
                let id = format!("session-{opened}");
                *sessions.live.lock().unwrap() = Some(id.clone());
                let headers = [
                    ("content-type", "application/json"),
                    ("mcp-session-id", id.as_str()),
                ];
                return reply(200, &headers, b"{}");
            }
            let live = sessions.live.lock().unwrap().clone();
            match recorded.header("mcp-session-id") {
                None => reply(400, &[], b""),
                Some(id) if Some(id) == live.as_deref() => {
                    reply(200, &[("content-type", "application/json")], b"{}")
                }
                Some(_) => reply(404, &[], b""),
            }
        })
    }
}

/// An exchange of `body`; `approved` gives it an approval with a nonce of its own.
fn exchange(body: &[u8], approved: Option<u8>) -> Value {
    let mut message = mcp_request(URL, &[("content-type", "application/json")], body, &[HOST]);
    if let Some(n) = approved {
        message["approval"] = json!({ "proof": "made-up" });
        message["nonce"] = json!(format!("{n:02}AAAAAAAAAAAAAAAAAAAA"));
    }
    message
}

/// How often the caller's `tools/call` reached `server`.
fn calls_sent(server: &Server) -> usize {
    let sent = server.requests();
    sent.iter().filter(|request| request.body == CALL).count()
}

/// The refusal, and the status the upstream turned the approved exchange away with: not that of
/// the handshake or the refresh that came after it.
fn spent(result: &ExecResult, status: u16) {
    assert_eq!(result.status, Status::Refused, "{result:?}");
    assert_eq!(result.code, Some(Code::HelperApprovalRefused), "{result:?}");
    assert_eq!(
        result.cause.as_deref(),
        Some("approval_spent"),
        "{result:?}"
    );
    assert_eq!(
        result.meta.reason.as_deref(),
        Some("approval_spent"),
        "{result:?}"
    );
    let answered = result.http.as_ref().map(|head| head.status);
    assert_eq!(answered, Some(status), "{result:?}");
    let meta = serde_json::to_value(&result.meta).unwrap();
    assert_eq!(meta["sent"], true, "{result:?}");
}

async fn world() -> (bma_exec::Executor, Server, Arc<Sessions>) {
    let (pki, net) = (Pki::new(), Arc::new(Net::default()));
    let sessions = Arc::new(Sessions::default());
    let server = serve(&net, &pki, HOST, BOUND_IP, sessions.handler()).await;
    (executor(broker(&net, &pki)), server, sessions)
}

#[tokio::test]
async fn an_approved_exchange_is_not_sent_again_after_its_session_expired() {
    let (exec, server, sessions) = world().await;
    assert_eq!(run(&exec, &exchange(INITIALIZE, None)).await.code, None);
    sessions.expire();
    spent(&run(&exec, &exchange(CALL, Some(1))).await, 404);
    assert_eq!(calls_sent(&server), 1, "the approved bytes went out twice");
    // The executor opened a new session all the same: the next approval is not wasted.
    assert_eq!(*sessions.opened.lock().unwrap(), 2);
    let next = run(&exec, &exchange(CALL, Some(2))).await;
    assert_eq!(next.code, None, "{next:?}");
    assert_eq!(next.http.as_ref().unwrap().status, 200);
    assert_eq!(calls_sent(&server), 2);
}

/// Another replica's entry, or a drained one: no session yet at a stateful upstream.
#[tokio::test]
async fn an_approved_exchange_on_an_entry_without_a_session_is_sent_once() {
    let (exec, server, sessions) = world().await;
    spent(&run(&exec, &exchange(CALL, Some(1))).await, 400);
    assert_eq!(calls_sent(&server), 1, "the approved bytes went out twice");
    assert_eq!(*sessions.opened.lock().unwrap(), 1);
    let next = run(&exec, &exchange(CALL, Some(2))).await;
    assert_eq!(next.code, None, "{next:?}");
    assert_eq!(next.http.as_ref().unwrap().status, 200);
    assert_eq!(calls_sent(&server), 2);
    assert_eq!(*sessions.opened.lock().unwrap(), 1);
}

#[tokio::test]
async fn a_call_without_an_approval_keeps_the_handshake_and_the_resend() {
    let (exec, server, sessions) = world().await;
    assert_eq!(run(&exec, &exchange(INITIALIZE, None)).await.code, None);
    sessions.expire();
    let result = run(&exec, &exchange(CALL, None)).await;
    assert_eq!(result.code, None, "{result:?}");
    assert_eq!(result.http.as_ref().unwrap().status, 200);
    assert_eq!(calls_sent(&server), 2);
    assert_eq!(*sessions.opened.lock().unwrap(), 2);
}

/// A `401` on a custodied token: the token is refreshed, since the gate passed, and the answer
/// is the refusal. The next approved call carries the fresh token.
#[tokio::test]
async fn an_approved_exchange_is_not_sent_again_after_a_401() {
    let fresh_only: support::Handler = Arc::new(|recorded: &Recorded| {
        if recorded.header("authorization") == Some(format!("Bearer {ACCESS_2}").as_str()) {
            return reply(200, &[("content-type", "application/json")], b"{}");
        }
        reply(401, &[], b"")
    });
    let world = World::new(Provider::new(3600, true), fresh_only).await;
    let reference = world.exchange().await["secret_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let approved = |n: u8| {
        let mut message = call(&reference);
        message["approval"] = json!({ "proof": "made-up" });
        message["nonce"] = json!(format!("{n:02}AAAAAAAAAAAAAAAAAAAA"));
        message
    };
    let sent = |world: &World| {
        let requests = world.mcp.requests();
        let rpc = |request: &&Recorded| request.body == oauth_provider::RPC;
        requests.iter().filter(rpc).count()
    };
    spent(&run(&world.exec, &approved(1)).await, 401);
    assert_eq!(sent(&world), 1, "the approved bytes went out twice");
    assert_eq!(world.provider.refreshes.load(Ordering::SeqCst), 1);
    let next = run(&world.exec, &approved(2)).await;
    assert_eq!(next.code, None, "{next:?}");
    assert_eq!(next.http.as_ref().unwrap().status, 200);
    assert_eq!(sent(&world), 2);
    assert_eq!(world.provider.refreshes.load(Ordering::SeqCst), 1);
}
