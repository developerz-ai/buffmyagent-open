//! Red-team case (slices 11 and 20): the app's own OAuth custody messages, `exchange`,
//! `refresh` and `forget`, carry the connector's `egress` and `proxy` like an `ExecRequest`. The
//! token and revocation endpoints are then dialed through that proxy, its login over verified
//! TLS only, and never from the executor's own address: a proxy that is down refuses the
//! exchange and the refresh (and leaves a forget unrevoked), unless the person set
//! `fallback_direct`, which goes direct once and says `proxy_fallback`. Evidence: the addresses
//! the executor dialed itself, what the proxy saw, and the grants the provider received.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

#[path = "../../bma-exec/tests/mcp_support/mod.rs"]
mod mcp_support;

#[path = "../../bma-exec/tests/oauth_provider/mod.rs"]
mod oauth_provider;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::Ordering;

use bma_exec::oauth;
use bma_redteam::proxies::{Behaviour, HostileProxy, Protocol, ProxyConfig};
use bma_types::Code;
use bma_vault::Injection;
use mcp_support::{item_id, seal, wire};
use oauth_provider::{AUTH_HOST, Provider, REVOKE_URL, World, by_ref, echo, exchange_body};
use serde_json::{Value, json};
use support::OTHER_IP;

const PROXY_IP: &str = "23.0.0.9";
const PROXY_ID: &str = "0192f0c0-5555-7000-8000-000000000005";
const PROXY_HOST: &str = "proxy.example.com";
const PROXY_CANARY: &[u8] = b"canary-oauth-proxy-password-5e1d";
const LOGIN_ITEM: u8 = 2;

/// A `CONNECT` proxy over TLS that tunnels to the authorization server.
async fn proxy(world: &World) -> HostileProxy {
    let proxy = HostileProxy::start(ProxyConfig {
        protocol: Protocol::Connect,
        tls: Some(world.pki.server(&[PROXY_HOST], &[])),
        behaviour: Behaviour::Normal,
        routes: HashMap::from([(AUTH_HOST.to_owned(), world.auth.addr)]),
    })
    .await
    .unwrap();
    world
        .net
        .answer(PROXY_HOST, &[&[PROXY_IP]])
        .route(PROXY_IP, proxy.addr);
    proxy
}

/// `message` with the connector's way out: through the proxy, with its sealed login.
fn via_proxy(mut message: Value, fallback_direct: bool) -> Value {
    let login = seal(
        item_id(LOGIN_ITEM),
        PROXY_CANARY,
        &[PROXY_HOST],
        Injection::ProxyBasic {
            username: "acct".into(),
        },
    );
    message["egress"] = json!({ "mode": "proxy" });
    message["proxy"] = json!({
        "id": PROXY_ID, "kind": "http_connect", "host": PROXY_HOST, "port": 443,
        "tls_to_proxy": true,
        "secret": { "reference": "bma://proxy-login", "item": item_id(LOGIN_ITEM).to_string() },
        "params": {}, "fallback_direct": fallback_direct,
    });
    message["items"] = json!([wire(&login)]);
    message
}

fn bytes(message: &Value) -> Vec<u8> {
    serde_json::to_vec(message).unwrap()
}

fn exchange_message(fallback_direct: bool) -> Value {
    let body: Value = serde_json::from_slice(&exchange_body("attempt-0001")).unwrap();
    via_proxy(body, fallback_direct)
}

fn refresh_message(reference: &str, fallback_direct: bool) -> Value {
    let body: Value = serde_json::from_slice(&by_ref(reference, json!({}))).unwrap();
    via_proxy(body, fallback_direct)
}

fn forget_message(reference: &str, fallback_direct: bool) -> Value {
    let extra = json!({ "revocation_endpoint": REVOKE_URL });
    let body: Value = serde_json::from_slice(&by_ref(reference, extra)).unwrap();
    via_proxy(body, fallback_direct)
}

/// How often the executor dialed the authorization server itself.
fn dialed_auth(world: &World) -> usize {
    let auth: IpAddr = OTHER_IP.parse().unwrap();
    let dialed = world.net.dialed.lock().unwrap();
    dialed.iter().filter(|ip| **ip == auth).count()
}

fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[tokio::test]
async fn proxy_exchange_refresh_and_forget_go_through_the_proxy() {
    let world = World::new(Provider::new(3600, true), echo()).await;
    let proxy = proxy(&world).await;
    let token = oauth::exchange(&world.exec, &bytes(&exchange_message(false)))
        .await
        .unwrap();
    assert_eq!(token["proxy_fallback"], json!(false), "{token}");
    let reference = token["secret_ref"].as_str().unwrap().to_owned();
    let refreshed = oauth::refresh(&world.exec, &bytes(&refresh_message(&reference, false)))
        .await
        .unwrap();
    assert_eq!(refreshed["proxy_fallback"], json!(false), "{refreshed}");
    assert_eq!(world.provider.refreshes.load(Ordering::SeqCst), 1);
    let forgotten = oauth::forget(&world.exec, &bytes(&forget_message(&reference, false)))
        .await
        .unwrap();
    let all_done = json!({ "forgotten": true, "revoked": true, "proxy_fallback": false });
    assert_eq!(forgotten, all_done);
    assert_eq!(world.provider.revocations.load(Ordering::SeqCst), 1);
    assert_eq!(
        dialed_auth(&world),
        0,
        "the executor dialed the token endpoint"
    );
    assert_eq!(proxy.connections(), 3, "one tunnel per message");
    // The login reached the proxy, as a `CONNECT` header, and never the token endpoint.
    assert!(holds(&proxy.seen(), b"Proxy-Authorization: Basic "));
    let posted = format!("{:?}", world.auth.requests());
    assert!(!posted.contains("Proxy-Authorization"), "{posted}");
    assert!(!posted.contains(&String::from_utf8_lossy(PROXY_CANARY).into_owned()));
}

#[tokio::test]
async fn proxy_a_proxy_that_is_down_fails_closed_for_every_message() {
    let world = World::new(Provider::new(3600, true), echo()).await;
    // The set is exchanged direct, then the connector's proxy goes down: its name answers and
    // nothing listens there.
    let reference = world.exchange().await["secret_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    world.net.dialed.lock().unwrap().clear();
    world.net.answer(PROXY_HOST, &[&[PROXY_IP]]);
    let exchanged = oauth::exchange(&world.exec, &bytes(&exchange_message(false))).await;
    assert_eq!(
        exchanged.err().map(|refusal| refusal.code),
        Some(Code::HostProxyUnreachable)
    );
    let refreshed = oauth::refresh(&world.exec, &bytes(&refresh_message(&reference, false))).await;
    assert_eq!(
        refreshed.err().map(|refusal| refusal.code),
        Some(Code::HostProxyUnreachable)
    );
    assert_eq!(world.provider.refreshes.load(Ordering::SeqCst), 0);
    // A forget still destroys the set; the revocation was never sent.
    let forgotten = oauth::forget(&world.exec, &bytes(&forget_message(&reference, false)))
        .await
        .unwrap();
    let unrevoked = json!({ "forgotten": true, "revoked": false, "proxy_fallback": false });
    assert_eq!(forgotten, unrevoked);
    assert_eq!(world.provider.revocations.load(Ordering::SeqCst), 0);
    assert_eq!(
        dialed_auth(&world),
        0,
        "the executor dialed the token endpoint"
    );
    assert_eq!(
        world.auth.requests().len(),
        1,
        "only the first, direct exchange"
    );
}

#[tokio::test]
async fn proxy_fallback_direct_goes_direct_once_per_message_and_says_so() {
    let world = World::new(Provider::new(3600, true), echo()).await;
    world.net.answer(PROXY_HOST, &[&[PROXY_IP]]);
    let token = oauth::exchange(&world.exec, &bytes(&exchange_message(true)))
        .await
        .unwrap();
    assert_eq!(token["proxy_fallback"], json!(true), "{token}");
    assert_eq!(dialed_auth(&world), 1);
    let reference = token["secret_ref"].as_str().unwrap().to_owned();
    let refreshed = oauth::refresh(&world.exec, &bytes(&refresh_message(&reference, true)))
        .await
        .unwrap();
    assert_eq!(refreshed["proxy_fallback"], json!(true), "{refreshed}");
    assert_eq!(dialed_auth(&world), 2);
    let forgotten = oauth::forget(&world.exec, &bytes(&forget_message(&reference, true)))
        .await
        .unwrap();
    let direct = json!({ "forgotten": true, "revoked": true, "proxy_fallback": true });
    assert_eq!(forgotten, direct);
    assert_eq!(dialed_auth(&world), 3);
}

/// What a case breaks in a message.
type Break = fn(&mut Value);

#[tokio::test]
async fn proxy_the_messages_obey_the_egress_rules_before_anything_is_dialed() {
    let world = World::new(Provider::new(3600, true), echo()).await;
    let reference = "bma://oauth-0123456789abcdef0123456789abcdef01234567";
    let broken: [(&str, Break, Code); 4] = [
        (
            "a proxy id that is not a UUID",
            |m| m["proxy"]["id"] = json!("proxy-a"),
            Code::BrokerRequestInvalid,
        ),
        (
            "a proxy under mode cloud",
            |m| m["egress"] = json!({ "mode": "cloud" }),
            Code::BrokerRequestInvalid,
        ),
        (
            "mode proxy without a proxy",
            |m| m["proxy"] = Value::Null,
            Code::BrokerRequestInvalid,
        ),
        (
            "a login over plain TCP",
            |m| m["proxy"]["tls_to_proxy"] = json!(false),
            Code::HostScheme,
        ),
    ];
    for (what, edit, code) in broken {
        let mut messages = [
            exchange_message(false),
            refresh_message(reference, false),
            forget_message(reference, false),
        ];
        for message in &mut messages {
            edit(message);
        }
        let [exchange, refresh, forget] = messages;
        let answers = [
            oauth::exchange(&world.exec, &bytes(&exchange)).await,
            oauth::refresh(&world.exec, &bytes(&refresh)).await,
            oauth::forget(&world.exec, &bytes(&forget)).await,
        ];
        for answer in answers {
            assert_eq!(
                answer.err().map(|refusal| refusal.code),
                Some(code),
                "{what}"
            );
        }
    }
    assert!(world.net.dialed.lock().unwrap().is_empty());
    assert!(world.auth.requests().is_empty());
}

#[tokio::test]
async fn proxy_a_forget_whose_proxy_login_is_revoked_still_destroys_the_set() {
    let world = World::new(Provider::new(3600, true), echo()).await;
    let reference = world.exchange().await["secret_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    world.net.dialed.lock().unwrap().clear();
    let _proxy = proxy(&world).await;
    // The person deleted the proxy connection: its login is revoked.
    let mut forget = forget_message(&reference, false);
    forget["proxy"]["secret"]["revoked"] = json!(true);
    let forgotten = oauth::forget(&world.exec, &bytes(&forget)).await.unwrap();
    let destroyed = json!({ "forgotten": true, "revoked": false, "proxy_fallback": false });
    assert_eq!(forgotten, destroyed);
    assert_eq!(world.provider.revocations.load(Ordering::SeqCst), 0);
    assert_eq!(dialed_auth(&world), 0, "the revocation never went direct");
    assert_eq!(
        world.auth.requests().len(),
        1,
        "only the exchange reached the provider"
    );
    // The set is gone: a refresh of it finds nothing.
    let refreshed = oauth::refresh(&world.exec, &bytes(&refresh_message(&reference, false))).await;
    assert_eq!(
        refreshed.err().map(|refusal| refusal.code),
        Some(Code::SecretNotFound)
    );
}
