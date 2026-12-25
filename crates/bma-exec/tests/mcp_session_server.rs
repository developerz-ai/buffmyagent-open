//! Whose an upstream MCP session is: it is kept for the server that named it and for the values
//! the connection was used with, and its id is sent to that server alone. Evidence: the
//! `mcp-session-id` each request reached each server with.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod mcp_support;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bma_broker::BoundUrl;
use bma_exec::http::Prepared;
use bma_exec::mcp_session::key;
use bma_exec::{ExecRequest, ExecResult, Executor, GateOutcome};
use bma_vault::Injection;
use mcp_support::{executor, item_id, mcp_request, run, seal, serve, wire, with_secret};
use serde_json::Value;
use support::{BOUND_IP, Net, OTHER_IP, Pki, Recorded, Server, binding, broker, reply};

const ONE: &str = "one.example.com";
const TWO: &str = "two.example.com";
const REFERENCE: &str = "bma://upstream-key";
const INITIALIZE: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
const LIST: &[u8] = br#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
const JSON: (&str, &str) = ("content-type", "application/json");

/// A server that names a session `<name>-<n>` on each `initialize`, knows only those, and asks
/// for one on every other request. With `to`, `/moved` leads there, and `/later` does once a
/// session is open.
fn upstream(name: &'static str, to: Option<&'static str>) -> support::Handler {
    let next = Arc::new(AtomicUsize::new(0));
    Arc::new(move |recorded: &Recorded| {
        let opens = String::from_utf8_lossy(&recorded.body).contains("\"initialize\"");
        let moved = recorded.target == "/moved" || (recorded.target == "/later" && !opens);
        if let Some(to) = to.filter(|_| moved) {
            return reply(307, &[("location", to)], b"");
        }
        if opens {
            let id = format!("{name}-{}", next.fetch_add(1, Ordering::SeqCst) + 1);
            return reply(200, &[JSON, ("mcp-session-id", id.as_str())], b"{}");
        }
        match recorded.header("mcp-session-id") {
            Some(id) if id.starts_with(name) => reply(200, &[JSON], b"{}"),
            Some(_) => reply(404, &[], b""),
            None => reply(400, &[], b""),
        }
    })
}

struct World {
    exec: Executor,
    one: Server,
    two: Server,
    secret: bool,
}

impl World {
    async fn new(secret: bool) -> Self {
        let (pki, net) = (Pki::new(), Arc::new(Net::default()));
        let to = Some("https://two.example.com/mcp");
        let one = serve(&net, &pki, ONE, BOUND_IP, upstream("one", to)).await;
        let two = serve(&net, &pki, TWO, OTHER_IP, upstream("two", None)).await;
        let exec = executor(broker(&net, &pki));
        Self {
            exec,
            one,
            two,
            secret,
        }
    }

    /// One exchange of the same connection, at `url`.
    async fn send(&self, url: &str, body: &[u8]) -> ExecResult {
        let request = mcp_request(url, &[JSON], body, &[ONE, TWO]);
        let request = if self.secret {
            let item = item_id(1);
            let sealed = seal(item, b"canary-key-0001", &[ONE, TWO], Injection::Bearer);
            with_secret(request, REFERENCE, item, &[wire(&sealed)])
        } else {
            request
        };
        run(&self.exec, &request).await
    }
}

fn status(result: &ExecResult) -> u16 {
    result
        .http
        .as_ref()
        .unwrap_or_else(|| panic!("{result:?}"))
        .status
}

/// The session id each request reached `server` with, in order.
fn ids(server: &Server) -> Vec<Option<String>> {
    let requests = server.requests();
    let id = |recorded: &Recorded| recorded.header("mcp-session-id").map(str::to_owned);
    requests.iter().map(id).collect()
}

fn of(server: &Server, name: &str) -> bool {
    ids(server).iter().flatten().all(|id| id.starts_with(name))
}

#[tokio::test]
async fn a_session_is_kept_per_server_with_a_secret_and_without() {
    for secret in [true, false] {
        let world = World::new(secret).await;
        let (one, two) = ("https://one.example.com/mcp", "https://two.example.com/mcp");
        assert_eq!(status(&world.send(one, INITIALIZE).await), 200);
        assert_eq!(status(&world.send(one, LIST).await), 200);
        assert_eq!(status(&world.send(two, LIST).await), 200);
        assert!(of(&world.two, "two-"), "{:?}", ids(&world.two));
        // The first server's own session is still there for it.
        assert_eq!(status(&world.send(one, LIST).await), 200);
        assert_eq!(ids(&world.one).last().unwrap().as_deref(), Some("one-1"));
        assert!(of(&world.one, "one-"), "{:?}", ids(&world.one));
    }
}

#[tokio::test]
async fn a_session_is_kept_per_endpoint_of_a_server() {
    let world = World::new(false).await;
    for endpoint in ["/mcp", "/other", "/mcp?team=b"] {
        let url = format!("https://one.example.com{endpoint}");
        assert_eq!(status(&world.send(&url, INITIALIZE).await), 200);
    }
    for (endpoint, id) in [
        ("/mcp", "one-1"),
        ("/other", "one-2"),
        ("/mcp?team=b", "one-3"),
    ] {
        let url = format!("https://one.example.com{endpoint}");
        assert_eq!(status(&world.send(&url, LIST).await), 200);
        assert_eq!(ids(&world.one).last().unwrap().as_deref(), Some(id));
    }
}

/// `307` keeps the method and the body, so an exchange goes on at the other server.
#[tokio::test]
async fn a_redirect_keeps_the_sessions_of_two_servers_apart() {
    let world = World::new(false).await;
    let (moved, own) = (
        "https://one.example.com/moved",
        "https://one.example.com/mcp",
    );
    assert_eq!(status(&world.send(own, INITIALIZE).await), 200);
    assert_eq!(status(&world.send(moved, INITIALIZE).await), 200);
    // The other server named a session on the way; the address asked is not its own.
    assert_eq!(status(&world.send(moved, LIST).await), 400);
    assert_eq!(status(&world.send(own, LIST).await), 200);
    // A session the first server named does not go along either.
    let later = "https://one.example.com/later";
    assert_eq!(status(&world.send(later, INITIALIZE).await), 200);
    assert_eq!(status(&world.send(later, LIST).await), 400);
    assert_eq!(ids(&world.one).last().unwrap().as_deref(), Some("one-2"));
    assert!(of(&world.one, "one-"), "{:?}", ids(&world.one));
    assert!(of(&world.two, "two-"), "{:?}", ids(&world.two));
}

#[test]
fn a_session_is_kept_per_plain_value_of_the_connection() {
    let key_with = |url: &str, fields: &[(&str, &str)]| {
        let mut message: Value = mcp_request(url, &[], LIST, &[ONE]);
        let fields: BTreeMap<_, _> = fields.iter().copied().collect();
        message["connection"]["fields"] = serde_json::to_value(fields).unwrap();
        let request = serde_json::from_value::<ExecRequest>(message).unwrap();
        let prepared = Prepared {
            method: http::Method::POST,
            url: BoundUrl::parse(url).unwrap(),
            headers: Vec::new(),
            body: bytes::Bytes::new(),
            resolved: None,
            login: None,
            binding: binding(&[ONE]),
            request_hash: String::new(),
            gate: GateOutcome::default(),
            resolve_ms: 0,
        };
        key(&request, &prepared, None)
    };
    let url = "https://one.example.com/mcp";
    let team = key_with(url, &[("tenant", "a"), ("note", "x")]);
    assert_eq!(team, key_with(url, &[("note", "x"), ("tenant", "a")]));
    for other in [
        key_with(url, &[("tenant", "b"), ("note", "x")]),
        key_with(url, &[("tenant", "a")]),
        key_with(url, &[]),
        // The same characters, cut elsewhere.
        key_with(url, &[("tenan", "ta"), ("note", "x")]),
    ] {
        assert_ne!(team, other);
    }
}
