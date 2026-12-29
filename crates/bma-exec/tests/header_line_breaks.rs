//! A caller's header value with a CR or a LF never reaches the wire: the call is refused before
//! anything is dialled, or goes out without a header the caller may not set. Judged by what a
//! real TLS server receives; a plain value of the same header arrives there first.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod exec_support;
mod mcp_support;

use std::sync::Arc;

use bma_broker::Broker;
use bma_exec::{ExecResult, Executor, Status};
use bma_types::Code;
use bma_vault::Injection;
use serde_json::{Value, json};
use support::{BOUND_IP, Net, Pki, Recorded, Server, broker, reply};

const HOST: &str = "api.example.com";
const LINE_BREAKS: [&str; 7] = [
    "a\rb",
    "a\nb",
    "a\r\n",
    "a\nx-injected: 1",
    "a\r\nx-injected: 1",
    "\r\nx-injected: 1",
    "a\r\n\r\nGET / HTTP/1.1",
];

/// An executor and the one server it can reach.
struct World {
    exec: Executor,
    server: Server,
}

impl World {
    async fn new(executor: impl Fn(Broker) -> Executor) -> Self {
        let (pki, net) = (Pki::new(), Arc::new(Net::default()));
        let answer = |_: &Recorded| reply(200, &[("content-type", "application/json")], b"{}");
        let server = mcp_support::serve(&net, &pki, HOST, BOUND_IP, Arc::new(answer)).await;
        Self {
            exec: executor(broker(&net, &pki)),
            server,
        }
    }

    /// Runs `request`: the result, the connections it opened and what the server received.
    async fn run(&self, request: &Value) -> (ExecResult, usize, Vec<Recorded>) {
        let (dialled, seen) = (self.server.connections(), self.server.requests().len());
        let result = mcp_support::run(&self.exec, request).await;
        let received = self.server.requests().split_off(seen);
        (result, self.server.connections() - dialled, received)
    }

    /// A plain value of `name` arrives: a bad one that was sent would be seen.
    async fn control(&self, name: &str, request: &Value) {
        let (result, _, received) = self.run(request).await;
        assert_eq!(result.status, Status::Ok, "{name}: {result:?}");
        assert_eq!(received[0].header(name), Some("plain"), "{name}");
    }

    async fn refused(&self, what: &str, code: Code, request: &Value) {
        let (result, dialled, received) = self.run(request).await;
        assert_eq!(result.status, Status::Refused, "{what}: {result:?}");
        assert_eq!(result.code, Some(code), "{what}");
        assert_eq!((dialled, received.len()), (0, 0), "{what}");
    }

    /// The call is made without the header `name`, and with nothing its `value` could add.
    async fn left_out(&self, name: &str, value: &str, request: &Value) {
        let (result, _, received) = self.run(request).await;
        assert_eq!(result.status, Status::Ok, "{name} {value:?}: {result:?}");
        let sent = &received[0].headers;
        let clean = |(sent, text): &(String, String)| {
            ![name, "x-injected"].contains(&sent.as_str()) && !text.contains(['\r', '\n'])
        };
        assert!(sent.iter().all(clean), "{name} {value:?}: {sent:?}");
    }
}

fn http_world() -> impl Future<Output = World> {
    World::new(|broker| exec_support::executor(broker, "replica-a"))
}

/// An `http` call that sets `name`, on a connection with a sealed bearer or with no secret.
fn http(name: &str, value: &str, secret: bool) -> Value {
    let mut request = exec_support::http_request(&format!("https://{HOST}/v1"), &[HOST]);
    if secret {
        let item = exec_support::item_id(1);
        let key = b"canary-not-a-real-token";
        let sealed = exec_support::sealed_value(item, key, &[HOST], Injection::Bearer);
        request = exec_support::with_secret(request, item, vec![sealed]);
    }
    request["request"]["headers"] = json!([[name, value]]);
    request
}

fn mcp(name: &str, value: &str) -> Value {
    let list = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    mcp_support::mcp_request(
        &format!("https://{HOST}/mcp"),
        &[(name, value)],
        list,
        &[HOST],
    )
}

#[tokio::test]
async fn an_http_call_with_a_line_break_in_a_header_is_refused_before_any_dial() {
    let world = http_world().await;
    for secret in [false, true] {
        world
            .control("x-test", &http("x-test", "plain", secret))
            .await;
        for value in LINE_BREAKS {
            for name in ["x-test", "content-type", "user-agent"] {
                let what = format!("{name} {value:?}, secret {secret}");
                let request = http(name, value, secret);
                world.refused(&what, Code::HostUrlInvalid, &request).await;
            }
        }
    }
}

/// A caller never sets `authorization` or a `proxy-*` header: it is left out before the request is
/// hashed.
#[tokio::test]
async fn a_header_no_caller_sets_is_left_out_whatever_it_holds() {
    let world = http_world().await;
    for value in LINE_BREAKS.into_iter().chain(["plain"]) {
        for name in ["authorization", "proxy-foo"] {
            let request = http(name, value, false);
            world.left_out(name, value, &request).await;
        }
    }
}

#[tokio::test]
async fn an_mcp_call_never_sends_a_line_break_in_a_header() {
    let world = World::new(mcp_support::executor).await;
    let version = "mcp-protocol-version";
    world.control(version, &mcp(version, "plain")).await;
    for value in LINE_BREAKS {
        let what = format!("{value:?}");
        let request = mcp(version, value);
        world.refused(&what, Code::HostUrlInvalid, &request).await;
        // A header MCP does not pass on is left out, whatever it holds.
        world.left_out("x-test", value, &mcp("x-test", value)).await;
    }
}
