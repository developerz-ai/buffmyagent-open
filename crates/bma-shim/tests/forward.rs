//! The stdio loop against a fake `/mcp`: round trips with byte-exact ids, the transport headers,
//! the `tools/list` cache, one refresh on a 401, the signed-out answers, the line cap, and an
//! output that carries protocol lines only, even at `TRACE`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bma_shim::token::Pending;
use bma_shim::{Credentials, Ended, Fixed, Forwarder, MAX_LINE, Token, serve};
use serde_json::Value;
use support::FakeApp;

/// An output the test reads back.
#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl tokio::io::AsyncWrite for Sink {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Sink {
    fn lines(&self) -> Vec<String> {
        let bytes = self.0.lock().unwrap().clone();
        String::from_utf8(bytes)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

async fn run(forwarder: &Arc<Forwarder>, input: &str) -> (Ended, Vec<String>) {
    let sink = Sink::default();
    let ended = serve(input.as_bytes(), sink.clone(), forwarder.clone())
        .await
        .unwrap();
    (ended, sink.lines())
}

fn signed_in(fake: &FakeApp, token: &str) -> Arc<Forwarder> {
    fake.accept(token);
    let credentials = Arc::new(Fixed::new(Some(Token::new(token.to_owned()))));
    Arc::new(Forwarder::new(fake.app(), credentials))
}

/// The raw text of the `id` member of an output line.
fn raw_id(line: &str) -> String {
    let fields: std::collections::BTreeMap<String, Box<serde_json::value::RawValue>> =
        serde_json::from_str(line).unwrap();
    fields["id"].get().to_owned()
}

#[tokio::test]
async fn messages_round_trip_with_the_clients_id_bytes() {
    let fake = FakeApp::start().await;
    let forwarder = signed_in(&fake, "agent-token-one");
    let input = [
        r#"{"jsonrpc":"2.0","id":1.50,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":"ü-id","method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","id":12345678901234567890,"method":"tools/call","params":{"name":"docs","arguments":{}}}"#,
    ];
    let (ended, lines) = run(&forwarder, &input.join("\n")).await;
    assert_eq!(ended, Ended::Closed);
    assert_eq!(lines.len(), 3, "a notification writes nothing: {lines:?}");
    let mut ids: Vec<String> = lines.iter().map(|l| raw_id(l)).collect();
    ids.sort();
    assert_eq!(ids, ["\"ü-id\"", "1.50", "12345678901234567890"]);
    let call = lines
        .iter()
        .find(|l| raw_id(l) == "12345678901234567890")
        .unwrap();
    let call: Value = serde_json::from_str(call).unwrap();
    assert_eq!(call["result"]["content"][0]["text"], "called \"docs\"");
    let seen = fake.requests("/mcp");
    assert_eq!(seen.len(), 4);
    for request in &seen {
        assert!(
            input.iter().any(|line| line.as_bytes() == request.body),
            "forwarded verbatim"
        );
        assert_eq!(request.header("accept"), Some("application/json"));
        assert_eq!(request.header("content-type"), Some("application/json"));
        assert_eq!(request.bearer(), Some("agent-token-one"));
    }
}

#[tokio::test]
async fn later_requests_carry_the_negotiated_version_and_modern_ones_mirror_the_body() {
    let fake = FakeApp::start().await;
    let forwarder = signed_in(&fake, "agent-token-two");
    run(&forwarder, r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#).await;
    run(&forwarder, r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#).await;
    let modern = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_resource","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}"#;
    run(&forwarder, modern).await;
    let seen = fake.requests("/mcp");
    assert_eq!(seen[0].header("mcp-protocol-version"), None);
    assert_eq!(seen[1].header("mcp-protocol-version"), Some("2025-06-18"));
    assert_eq!(seen[2].header("mcp-protocol-version"), Some("2026-07-28"));
    assert_eq!(seen[2].header("mcp-method"), Some("tools/call"));
    assert_eq!(seen[2].header("mcp-name"), Some("read_resource"));
}

#[tokio::test]
async fn tools_list_is_answered_from_memory_within_a_minute() {
    let fake = FakeApp::start().await;
    let forwarder = signed_in(&fake, "agent-token-three");
    let (_, first) = run(
        &forwarder,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
    )
    .await;
    let (_, second) = run(
        &forwarder,
        r#"{"jsonrpc":"2.0","id":"b","method":"tools/list"}"#,
    )
    .await;
    assert_eq!(fake.requests("/mcp").len(), 1);
    let (first, second): (Value, Value) = (
        serde_json::from_str(&first[0]).unwrap(),
        serde_json::from_str(&second[0]).unwrap(),
    );
    assert_eq!(first["result"], second["result"]);
    assert_eq!(second["id"], "b");
    assert_eq!(second["result"]["tools"].as_array().unwrap().len(), 6);
}

/// Hands out `stale`, then `fresh` on the first refresh, then nothing.
struct Rotating {
    refreshes: AtomicUsize,
}

impl Credentials for Rotating {
    fn current(&self) -> Pending<'_> {
        Box::pin(async { Ok(Some(Token::new("stale-token".to_owned()))) })
    }
    fn refreshed<'a>(&'a self, stale: &'a Token) -> Pending<'a> {
        assert_eq!(stale.reveal(), "stale-token");
        let first = self.refreshes.fetch_add(1, Ordering::SeqCst) == 0;
        Box::pin(async move { Ok(first.then(|| Token::new("fresh-token".to_owned()))) })
    }
}

#[tokio::test]
async fn a_401_refreshes_once_and_retries_and_a_second_names_login() {
    let fake = FakeApp::start().await;
    fake.accept("fresh-token");
    let credentials = Arc::new(Rotating {
        refreshes: AtomicUsize::new(0),
    });
    let forwarder = Arc::new(Forwarder::new(fake.app(), credentials.clone()));
    let call = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"docs"}}"#;
    let (_, lines) = run(&forwarder, call).await;
    let answer: Value = serde_json::from_str(&lines[0]).unwrap();
    assert_eq!(answer["result"]["content"][0]["text"], "called \"docs\"");
    let bearers: Vec<_> = fake
        .requests("/mcp")
        .iter()
        .map(|r| r.bearer().unwrap().to_owned())
        .collect();
    assert_eq!(bearers, ["stale-token", "fresh-token"]);

    fake.state.lock().unwrap().access.clear();
    let (_, lines) = run(&forwarder, call).await;
    let answer: Value = serde_json::from_str(&lines[0]).unwrap();
    assert_eq!(answer["result"]["isError"], true);
    let text = answer["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("buffmyagent mcp login"), "{text}");
    assert_eq!(credentials.refreshes.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn signed_out_initialize_is_answered_and_the_first_tool_call_ends_the_shim() {
    let fake = FakeApp::start().await;
    let forwarder = Arc::new(Forwarder::new(fake.app(), Arc::new(Fixed::new(None))));
    let (ended, lines) = run(
        &forwarder,
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
    )
    .await;
    assert_eq!(ended, Ended::Closed);
    let init: Value = serde_json::from_str(&lines[0]).unwrap();
    assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
    let (_, lines) = run(
        &forwarder,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
    )
    .await;
    let list: Value = serde_json::from_str(&lines[0]).unwrap();
    assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 6);
    let input = "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"docs\"}}\n\
                 {\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"docs\"}}\n";
    let (ended, lines) = run(&forwarder, input).await;
    assert_eq!(ended, Ended::SignedOut);
    let call: Value = serde_json::from_str(&lines[0]).unwrap();
    assert_eq!(
        call["result"]["content"][0]["text"],
        bma_shim::signed_out::SIGN_IN
    );
    assert!(fake.requests("/mcp").is_empty(), "nothing reached the hub");
}

#[tokio::test]
async fn a_line_over_the_cap_is_refused_and_the_next_line_is_served() {
    let fake = FakeApp::start().await;
    let forwarder = signed_in(&fake, "agent-token-four");
    let huge = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"ping","params":{{"x":"{}"}}}}"#,
        "a".repeat(MAX_LINE)
    );
    let input =
        format!("{huge}\nnot json\n[1]\n{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}}\n");
    let (_, lines) = run(&forwarder, &input).await;
    let answers: Vec<Value> = lines
        .iter()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let errors: Vec<_> = answers.iter().filter(|a| a["id"].is_null()).collect();
    assert_eq!(errors.len(), 3);
    assert!(
        errors
            .iter()
            .any(|e| e["error"]["data"]["code"] == "X_HELPER_FRAME_TOO_LARGE")
    );
    assert!(errors.iter().any(|e| e["error"]["code"] == -32700));
    assert!(
        errors
            .iter()
            .any(|e| e["error"]["code"] == -32600 && e["error"]["data"].is_null())
    );
    assert!(
        answers
            .iter()
            .any(|a| a["id"] == 2 && a["result"].is_object())
    );
    assert_eq!(
        fake.requests("/mcp").len(),
        1,
        "only the last line went upstream"
    );
}

#[tokio::test]
async fn an_unreachable_hub_is_a_json_rpc_error_naming_the_code() {
    let closed =
        bma_shim::App::with_broker("https://app.example.com:1", test_broker(), true).unwrap();
    let token = Token::new("tok-tok".to_owned());
    let forwarder_closed = Arc::new(Forwarder::new(closed, Arc::new(Fixed::new(Some(token)))));
    let (_, lines) = run(
        &forwarder_closed,
        r#"{"jsonrpc":"2.0","id":9,"method":"ping"}"#,
    )
    .await;
    let answer: Value = serde_json::from_str(&lines[0]).unwrap();
    assert_eq!(answer["id"], 9);
    assert!(
        answer["error"]["data"]["code"]
            .as_str()
            .unwrap()
            .starts_with("X_HOST_")
    );
}

fn test_broker() -> bma_broker::Broker {
    let pki = support::Pki::new();
    bma_broker::Broker {
        resolver: Arc::new(LoopbackOnly),
        connect: Arc::new(bma_broker::Direct),
        trust: pki.trust(),
        profile: bma_broker::Profile::Helper { local_marked: true },
    }
}

struct LoopbackOnly;

impl bma_broker::Resolve for LoopbackOnly {
    fn lookup<'a>(&'a self, _: &'a str) -> bma_broker::Lookup<'a> {
        Box::pin(async { Ok(vec![std::net::IpAddr::from([127, 0, 0, 1])]) })
    }
}
