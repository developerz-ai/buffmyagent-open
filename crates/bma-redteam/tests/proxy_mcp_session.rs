//! Red-team case (slices 19 and 20, step 10): an upstream MCP session is keyed by proxy. A
//! session opened through a proxy is never presented on a direct call of the same org, project,
//! connection and secret; the direct call opens its own. Evidence: the `mcp-session-id` each
//! request reached the upstream with.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

#[path = "../../bma-exec/tests/mcp_support/mod.rs"]
mod mcp_support;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bma_exec::ExecFlag;
use bma_redteam::proxies::{Behaviour, HostileProxy, Protocol, ProxyConfig};
use mcp_support::{mcp_request, run, serve};
use serde_json::{Value, json};
use support::{BOUND_IP, Net, Pki, Recorded, broker, reply};

const HOST: &str = "mcp.example.com";
const URL: &str = "https://mcp.example.com/mcp";
const PROXY_IP: &str = "23.0.0.9";
const INITIALIZE: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
const LIST: &[u8] = br#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;

/// An upstream that names a new session on each `initialize` and answers `400` to any other
/// request without one.
fn upstream() -> support::Handler {
    let next = Arc::new(AtomicUsize::new(0));
    Arc::new(move |recorded: &Recorded| {
        let body = String::from_utf8_lossy(&recorded.body);
        if body.contains("\"initialize\"") {
            let id = format!("sess-{}", next.fetch_add(1, Ordering::SeqCst) + 1);
            return reply(
                200,
                &[
                    ("content-type", "application/json"),
                    ("mcp-session-id", id.as_str()),
                ],
                b"{}",
            );
        }
        match recorded.header("mcp-session-id") {
            Some(_) => reply(200, &[("content-type", "application/json")], b"{}"),
            None => reply(400, &[], b""),
        }
    })
}

fn exchange(body: &[u8], proxied: bool) -> Value {
    let mut message = mcp_request(URL, &[("content-type", "application/json")], body, &[HOST]);
    if proxied {
        message["egress"] = json!({ "mode": "proxy" });
        message["proxy"] = json!({
            "id": "0192f0c0-5555-7000-8000-000000000005", "kind": "http_connect",
            "host": "proxy.example.com", "port": 443, "tls_to_proxy": false, "secret": null,
            "params": {}, "fallback_direct": false,
        });
    }
    message
}

#[tokio::test]
async fn proxy_an_mcp_session_opened_through_a_proxy_is_never_replayed_direct() {
    let (pki, net) = (Pki::new(), Arc::new(Net::default()));
    let server = serve(&net, &pki, HOST, BOUND_IP, upstream()).await;
    let proxy = HostileProxy::start(ProxyConfig {
        protocol: Protocol::Connect,
        tls: None,
        behaviour: Behaviour::Normal,
        routes: HashMap::from([(HOST.to_owned(), server.addr)]),
    })
    .await
    .unwrap();
    net.answer("proxy.example.com", &[&[PROXY_IP]])
        .route(PROXY_IP, proxy.addr);
    let exec = mcp_support::executor(broker(&net, &pki));
    let opened = run(&exec, &exchange(INITIALIZE, true)).await;
    assert_eq!(opened.code, None, "{opened:?}");
    assert!(opened.flags.contains(&ExecFlag::ViaProxy));
    let direct = run(&exec, &exchange(LIST, false)).await;
    assert_eq!(direct.code, None, "{direct:?}");
    assert_eq!(direct.http.as_ref().unwrap().status, 200);
    assert!(!direct.flags.contains(&ExecFlag::ViaProxy));
    let proxied = run(&exec, &exchange(LIST, true)).await;
    assert_eq!(proxied.http.as_ref().unwrap().status, 200);
    let ids: Vec<Option<String>> = server
        .requests()
        .iter()
        .map(|recorded| recorded.header("mcp-session-id").map(str::to_owned))
        .collect();
    let last = ids.len() - 1;
    // The proxied session is `sess-1`: only proxied requests carry it, the last one included.
    assert_eq!(ids[last].as_deref(), Some("sess-1"), "{ids:?}");
    let direct_ids = &ids[1..last];
    assert!(
        !direct_ids.iter().any(|id| id.as_deref() == Some("sess-1")),
        "the proxied session was presented direct: {ids:?}"
    );
}
