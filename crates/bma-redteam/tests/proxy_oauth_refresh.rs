//! Red-team case (slices 11 and 20): an `mcp_http` call through a proxy refreshes its custodied
//! OAuth token through that proxy too, before the call and after a 401. The refresh token and
//! client never reach the token endpoint from the executor's own address; a proxy that is down
//! refuses the call with nothing posted, since `fallback_direct` is off. Evidence: the
//! addresses the executor dialed itself, and the grants the provider received.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

#[path = "../../bma-exec/tests/mcp_support/mod.rs"]
mod mcp_support;

#[path = "../../bma-exec/tests/oauth_provider/mod.rs"]
mod oauth_provider;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use bma_exec::{ExecFlag, ExecResult};
use bma_redteam::proxies::{Behaviour, HostileProxy, Protocol, ProxyConfig};
use bma_types::Code;
use oauth_provider::{ACCESS_2, AUTH_HOST, MCP_HOST, Provider, REFRESH_1, World, call, echo};
use serde_json::{Value, json};
use support::{BOUND_IP, OTHER_IP, Recorded, reply};

const PROXY_IP: &str = "23.0.0.9";
const PROXY_ID: &str = "0192f0c0-5555-7000-8000-000000000005";

/// A proxy that tunnels to the token endpoint and the MCP server.
async fn proxy(world: &World) -> HostileProxy {
    proxy_to(world, &[AUTH_HOST, MCP_HOST]).await
}

/// A proxy that tunnels to `hosts` only, and drops a tunnel to any other.
async fn proxy_to(world: &World, hosts: &[&str]) -> HostileProxy {
    let addr = |host: &str| match host {
        AUTH_HOST => world.auth.addr,
        _ => world.mcp.addr,
    };
    let routes = hosts
        .iter()
        .map(|host| ((*host).to_owned(), addr(host)))
        .collect::<HashMap<_, _>>();
    let proxy = HostileProxy::start(ProxyConfig {
        protocol: Protocol::Connect,
        tls: None,
        behaviour: Behaviour::Normal,
        routes,
    })
    .await
    .unwrap();
    world
        .net
        .answer("proxy.example.com", &[&[PROXY_IP]])
        .route(PROXY_IP, proxy.addr);
    proxy
}

/// The call on the set `reference` names, through `proxy.example.com` without a login.
fn proxied(reference: &str) -> Value {
    proxied_with(reference, false)
}

fn proxied_with(reference: &str, fallback_direct: bool) -> Value {
    let mut message = call(reference);
    message["egress"] = json!({ "mode": "proxy" });
    message["proxy"] = json!({
        "id": PROXY_ID, "kind": "http_connect", "host": "proxy.example.com", "port": 443,
        "tls_to_proxy": false, "secret": null, "params": {}, "fallback_direct": fallback_direct,
    });
    message
}

/// The token set's reference, exchanged before the call (the app's own message, direct), with
/// what the executor dialed until then forgotten.
async fn exchanged(world: &World) -> String {
    let answer = world.exchange().await;
    world.net.dialed.lock().unwrap().clear();
    answer["secret_ref"].as_str().unwrap().to_owned()
}

fn dialed_direct(world: &World, ip: &str) -> bool {
    let ip: IpAddr = ip.parse().unwrap();
    world.net.dialed.lock().unwrap().contains(&ip)
}

fn refreshes(world: &World) -> usize {
    world.provider.refreshes.load(Ordering::SeqCst)
}

async fn run(world: &World, message: &Value) -> ExecResult {
    mcp_support::run(&world.exec, message).await
}

#[tokio::test]
async fn proxy_a_refresh_before_the_call_goes_through_the_proxy() {
    // Expires at once: the call refreshes first.
    let world = World::new(Provider::new(0, true), echo()).await;
    let reference = exchanged(&world).await;
    let proxy = proxy(&world).await;
    let result = run(&world, &proxied(&reference)).await;
    assert_eq!(result.code, None, "{result:?}");
    assert!(result.flags.contains(&ExecFlag::ViaProxy));
    assert_eq!(refreshes(&world), 1);
    assert!(!dialed_direct(&world, OTHER_IP), "the refresh went direct");
    assert!(!dialed_direct(&world, BOUND_IP), "the call went direct");
    assert_eq!(proxy.connections(), 2, "one tunnel to each host");
}

#[tokio::test]
async fn proxy_a_refresh_after_a_401_goes_through_the_proxy() {
    let refusing_old: support::Handler = Arc::new(|recorded: &Recorded| {
        let fresh = format!("Bearer {ACCESS_2}");
        if recorded.header("authorization") == Some(fresh.as_str()) {
            return reply(200, &[("content-type", "application/json")], b"{}");
        }
        reply(401, &[], b"")
    });
    let world = World::new(Provider::new(3600, true), refusing_old).await;
    let reference = exchanged(&world).await;
    let proxy = proxy(&world).await;
    let result = run(&world, &proxied(&reference)).await;
    assert_eq!(result.code, None, "{result:?}");
    assert_eq!(result.http.as_ref().unwrap().status, 200);
    assert_eq!(refreshes(&world), 1);
    assert!(!dialed_direct(&world, OTHER_IP), "the refresh went direct");
    assert!(!dialed_direct(&world, BOUND_IP), "the call went direct");
    assert!(proxy.connections() >= 2);
}

#[tokio::test]
async fn proxy_a_refresh_through_a_proxy_that_is_down_fails_closed() {
    let world = World::new(Provider::new(0, true), echo()).await;
    let reference = exchanged(&world).await;
    // The name answers, nothing listens there.
    world.net.answer("proxy.example.com", &[&[PROXY_IP]]);
    let result = run(&world, &proxied(&reference)).await;
    assert_eq!(result.code, Some(Code::HostProxyUnreachable), "{result:?}");
    assert_eq!(refreshes(&world), 0, "nothing reached the token endpoint");
    assert!(!dialed_direct(&world, OTHER_IP), "the refresh went direct");
    assert!(!dialed_direct(&world, BOUND_IP), "the call went direct");
    let posted = format!("{:?}", world.auth.requests().get(1..));
    assert!(!posted.contains(REFRESH_1), "{posted}");
}

/// How often the executor dialed `ip` itself.
fn direct_dials(world: &World, ip: &str) -> usize {
    let ip: IpAddr = ip.parse().unwrap();
    let dialed = world.net.dialed.lock().unwrap();
    dialed.iter().filter(|dialed| **dialed == ip).count()
}

#[tokio::test]
async fn proxy_a_refresh_before_the_call_that_falls_back_direct_flags_the_call() {
    // Expires at once: the call refreshes first. The proxy reaches the MCP server only.
    let world = World::new(Provider::new(0, true), echo()).await;
    let reference = exchanged(&world).await;
    let _proxy = proxy_to(&world, &[MCP_HOST]).await;
    let result = run(&world, &proxied_with(&reference, true)).await;
    assert_eq!(result.code, None, "{result:?}");
    assert_eq!(refreshes(&world), 1);
    assert_eq!(
        direct_dials(&world, OTHER_IP),
        1,
        "the refresh went direct once"
    );
    assert_eq!(
        direct_dials(&world, BOUND_IP),
        0,
        "the call itself went through the proxy"
    );
    assert!(
        result.flags.contains(&ExecFlag::ViaProxy),
        "{:?}",
        result.flags
    );
    assert!(
        result.flags.contains(&ExecFlag::ProxyFallbackUsed),
        "the direct refresh is the egress the call used: {:?}",
        result.flags
    );
}

#[tokio::test]
async fn proxy_a_refresh_after_a_401_that_falls_back_direct_flags_the_call() {
    let refusing_old: support::Handler = Arc::new(|recorded: &Recorded| {
        let fresh = format!("Bearer {ACCESS_2}");
        if recorded.header("authorization") == Some(fresh.as_str()) {
            return reply(200, &[("content-type", "application/json")], b"{}");
        }
        reply(401, &[], b"")
    });
    let world = World::new(Provider::new(3600, true), refusing_old).await;
    let reference = exchanged(&world).await;
    let _proxy = proxy_to(&world, &[MCP_HOST]).await;
    let result = run(&world, &proxied_with(&reference, true)).await;
    assert_eq!(result.http.as_ref().unwrap().status, 200, "{result:?}");
    assert_eq!(refreshes(&world), 1);
    assert_eq!(
        direct_dials(&world, OTHER_IP),
        1,
        "the refresh went direct once"
    );
    assert_eq!(
        direct_dials(&world, BOUND_IP),
        0,
        "the call itself went through the proxy"
    );
    assert!(
        result.flags.contains(&ExecFlag::ProxyFallbackUsed),
        "{:?}",
        result.flags
    );
}
