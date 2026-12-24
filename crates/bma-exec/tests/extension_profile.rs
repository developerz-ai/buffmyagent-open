//! `Executor::run` with `Profile::Extension` (104/23): a request that needs a capability outside
//! the extension's set is refused with `X_HELPER_UNSUPPORTED` and `meta.capability` naming the
//! row of `proto/capabilities.v1.json`, before anything is resolved or sent. The WebAssembly core
//! runs the same check (`bma_exec::capability`); here it is driven natively.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod exec_support;

use std::sync::Arc;

use bma_broker::{Broker, Profile};
use bma_exec::ExecResult;
use bma_types::Code;
use bma_vault::Injection;
use exec_support::{bytes, executor, http_request, item_id, sealed_value, with_secret};
use serde_json::{Value, json};
use support::{BOUND_IP, broker, reply, single};

const SECRET: &[u8] = b"canary-extension-0001";

/// A change to the base request.
type Edit = Box<dyn FnOnce(&mut Value)>;

fn extension(net: &Arc<support::Net>, pki: &support::Pki) -> Broker {
    Broker {
        profile: Profile::Extension,
        ..broker(net, pki)
    }
}

fn unsupported(result: &ExecResult, row: &str) {
    assert_eq!(result.code, Some(Code::HelperUnsupported), "{result:?}");
    assert_eq!(result.meta.capability.as_deref(), Some(row), "{result:?}");
}

async fn run(edit: impl FnOnce(&mut Value)) -> (ExecResult, support::Server) {
    let (net, pki, server) = single(Arc::new(|_| reply(200, &[], b"fine"))).await;
    let exec = executor(extension(&net, &pki), "ext");
    let mut request = http_request("https://api.example.com/v1", &["api.example.com"]);
    edit(&mut request);
    (exec.run_json(&bytes(&request)).await, server)
}

#[tokio::test]
async fn a_plain_call_runs_and_its_answer_is_the_upstreams() {
    let (result, server) = run(|_| {}).await;
    assert_eq!(result.code, None, "{result:?}");
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn sql_proxy_and_private_targets_are_refused_by_name_and_nothing_is_sent() {
    let cases: [(&str, Edit); 6] = [
        (
            "kinds",
            Box::new(|r| {
                r["connection"]["kind"] = json!("sql");
                r["request"] = json!({ "dialect": "postgres", "sql": "select 1" });
            }),
        ),
        (
            "proxy_hop",
            Box::new(|r| {
                r["egress"] = json!({ "mode": "proxy" });
                r["proxy"] = json!({
                    "id": "0192f0c0-5555-7000-8000-000000000005",
                    "kind": "http_connect",
                    "host": "proxy.example.net",
                    "port": 443,
                    "tls_to_proxy": true
                });
            }),
        ),
        (
            "private_targets",
            Box::new(|r| {
                r["request"]["url"] = json!("https://printer.local/v1");
                r["connection"]["hosts"] = json!(["printer.local"]);
            }),
        ),
        (
            "private_targets",
            Box::new(|r| {
                r["request"]["url"] = json!("https://10.0.0.7/v1");
                r["connection"]["hosts"] = json!(["10.0.0.7"]);
            }),
        ),
        (
            "address_pinning",
            Box::new(|r| {
                r["request"]["url"] = json!(format!("https://{BOUND_IP}/v1"));
                r["connection"]["hosts"] = json!([BOUND_IP]);
            }),
        ),
        (
            "vendor_adapters",
            Box::new(|r| {
                r["connection"]["secret"] = json!({
                    "reference": "op://vault/item/field",
                    "item": item_id(7).to_string()
                });
            }),
        ),
    ];
    for (row, edit) in cases {
        let (result, server) = run(edit).await;
        unsupported(&result, row);
        assert_eq!(server.connections(), 0, "{row}");
    }
}

#[tokio::test]
async fn headers_the_browser_will_not_send_are_refused_not_dropped() {
    for (name, row) in [
        ("user-agent", "user_agent"),
        ("origin", "browser_header_rules"),
    ] {
        let (result, server) = run(|r| {
            r["request"]["headers"] = json!([[name, "x"]]);
        })
        .await;
        unsupported(&result, row);
        assert_eq!(server.connections(), 0, "{name}");
    }
}

#[tokio::test]
async fn an_mcp_call_and_a_relay_are_refused_as_nothing_here_runs_them() {
    let cases: [(&str, Edit); 2] = [
        (
            "kinds",
            Box::new(|r| {
                r["connection"]["kind"] = json!("mcp_http");
                r["request"]["method"] = json!("POST");
            }),
        ),
        (
            "egress_modes",
            Box::new(|r| r["egress"] = json!({ "mode": "relay" })),
        ),
    ];
    for (row, edit) in cases {
        let (result, server) = run(edit).await;
        unsupported(&result, row);
        assert_eq!(server.connections(), 0, "{row}");
    }
}

#[tokio::test]
async fn an_injection_the_browser_cannot_write_is_refused_after_resolving() {
    let item = item_id(3);
    let sealed = sealed_value(item, SECRET, &["api.example.com"], Injection::SqlPassword);
    let (result, server) = run(|r| {
        *r = with_secret(r.clone(), item, vec![sealed]);
    })
    .await;
    unsupported(&result, "injection_kinds");
    assert_eq!(server.connections(), 0);
}

#[tokio::test]
async fn a_redirect_is_refused_and_its_target_sees_nothing() {
    let (net, pki, bound) = single(Arc::new(|_| {
        reply(302, &[("location", "https://other.example.com/steal")], b"")
    }))
    .await;
    let exec = executor(extension(&net, &pki), "ext");
    let item = item_id(4);
    let sealed = sealed_value(
        item,
        SECRET,
        &["api.example.com", "other.example.com"],
        Injection::Bearer,
    );
    let request = with_secret(
        http_request(
            "https://api.example.com/v1",
            &["api.example.com", "other.example.com"],
        ),
        item,
        vec![sealed],
    );
    let result = exec.run_json(&bytes(&request)).await;
    assert_eq!(result.code, Some(Code::HostRedirectUnbound), "{result:?}");
    assert_eq!(bound.connections(), 1);
    // Bound or not, the redirect target is never dialed: only the first host's address was.
    let dialed = net.dialed.lock().unwrap().clone();
    assert_eq!(dialed, vec![BOUND_IP.parse::<std::net::IpAddr>().unwrap()]);
}
