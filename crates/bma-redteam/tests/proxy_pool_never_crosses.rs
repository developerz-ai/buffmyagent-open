//! Red-team case (slices 19 and 20): a pooled connection never crosses a proxy. A direct call,
//! a call through one proxy and a call through another, all on one connection and secret,
//! each get their own pooled connection; a second call through the same proxy reuses its
//! tunnel. Evidence: connections each proxy accepted, and the target's connections by source.
//! A tunnel is reused only on the route it was opened on: another username (a new country or
//! session), protocol, endpoint, TLS or login item is another key.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

#[path = "../../bma-exec/tests/exec_support/mod.rs"]
mod exec_support;

mod proxy_support;

use bma_broker::{
    Binding, HostPattern, Injection, ProxyHop, ProxyKind, ProxyLogin, ProxyParams, ProxySpec,
    SecretBytes,
};
use bma_exec::ExecFlag;
use bma_redteam::proxies::{Behaviour, Protocol};
use bma_types::ItemId;
use proxy_support::{Ask, DIRECT, PROXY_USER, TUNNELLED, has_flag, holds, profiles, world_with};
use serde_json::json;

const OTHER_PROXY_ID: &str = "0192f0c0-5555-7000-8000-000000000006";

#[tokio::test]
async fn proxy_pooled_connections_never_cross_a_proxy() {
    for (name, profile) in profiles() {
        let world = world_with(&profile, true).await;
        let tls = || {
            Some(
                world
                    .pki
                    .server(&["proxy.example.com", "proxy-b.example.com"], &[]),
            )
        };
        let first = world
            .proxy_at(
                "proxy.example.com",
                "23.0.0.9",
                Protocol::Connect,
                tls(),
                Behaviour::Normal,
            )
            .await;
        let second = world
            .proxy_at(
                "proxy-b.example.com",
                "23.0.0.10",
                Protocol::Connect,
                tls(),
                Behaviour::Normal,
            )
            .await;
        let via = |id: &str, host: &str| {
            let mut ask = Ask::new("http_connect");
            ask.proxy = Some((id.into(), host.into()));
            ask.message()
        };
        let mut direct = Ask::new("http_connect");
        direct.proxy = None;
        let calls = [
            (direct.message(), false),
            (via(proxy_support::PROXY_ID, "proxy.example.com"), true),
            (via(proxy_support::PROXY_ID, "proxy.example.com"), true),
            (via(OTHER_PROXY_ID, "proxy-b.example.com"), true),
            (direct.message(), false),
        ];
        for (message, proxied) in &calls {
            let result = world.run(message).await;
            assert_eq!(result.code, None, "{name}: {result:?}");
            assert_eq!(has_flag(&result, ExecFlag::ViaProxy), *proxied, "{name}");
        }
        // One tunnel per proxy, reused by the second call through the first proxy.
        assert_eq!(first.connections(), 1, "{name}");
        assert_eq!(second.connections(), 1, "{name}");
        // The direct connection was reused by the last call, and never handed to a proxied one.
        assert_eq!(world.target.connections_from(DIRECT), 1, "{name}");
        assert_eq!(world.target.connections_from(TUNNELLED), 2, "{name}");
        assert_eq!(world.target.heads().len(), 5, "{name}");
    }
}

#[tokio::test]
async fn proxy_a_new_country_on_the_same_proxy_is_a_new_tunnel() {
    for (name, profile) in profiles() {
        let world = world_with(&profile, true).await;
        let proxy = world
            .proxy(Protocol::Connect, true, Behaviour::Normal)
            .await;
        let exit = |country: &str| {
            let mut message = Ask::new("http_connect").message();
            message["proxy"]["params"] = json!({
                "username_template": "{user}-country-{country}",
                "country": country,
            });
            message
        };
        for country in ["de", "us", "de"] {
            let result = world.run(&exit(country)).await;
            assert_eq!(result.code, None, "{name} {country}: {result:?}");
        }
        // `de`, then `us` on a tunnel of its own, then `de` again on the first tunnel.
        assert_eq!(proxy.connections(), 2, "{name}");
        assert_eq!(world.target.connections_from(TUNNELLED), 2, "{name}");
        assert_eq!(world.target.connections_from(DIRECT), 0, "{name}");
        let seen = proxy.seen();
        for country in ["de", "us"] {
            let login = format!("{PROXY_USER}-country-{country}:");
            let encoded = base64_of(login.as_bytes());
            assert!(
                holds(&seen, &encoded),
                "{name}: no tunnel logged in as {country}"
            );
        }
    }
}

/// The base64 of `prefix` as it starts a `Proxy-Authorization: Basic` value, cut to whole
/// groups so the password that follows does not change it.
fn base64_of(prefix: &[u8]) -> Vec<u8> {
    use base64::Engine;
    let whole = prefix.len() / 3 * 3;
    base64::engine::general_purpose::STANDARD
        .encode(&prefix[..whole])
        .into_bytes()
}

#[test]
fn proxy_the_pool_key_names_every_part_of_the_route() {
    let secret = SecretBytes::new(b"canary-proxy-password".to_vec());
    let binding = Binding::new(
        vec![HostPattern::parse("proxy.example.com").unwrap()],
        vec![443, 1080],
        false,
    );
    let connect = Injection::ProxyBasic {
        username: PROXY_USER.into(),
    };
    let socks = Injection::Socks5Userpass {
        username: PROXY_USER.into(),
    };
    let spec = |kind, port, tls, item: u128, country: Option<&str>| ProxySpec {
        id: proxy_support::PROXY_ID.into(),
        kind,
        host: "proxy.example.com".into(),
        port,
        tls_to_proxy: tls,
        login: tls.then(|| ProxyLogin {
            injection: if kind == ProxyKind::Socks5 {
                &socks
            } else {
                &connect
            },
            secret: &secret,
            binding: &binding,
            item: ItemId::from_u128(item),
            version: 1,
        }),
        params: ProxyParams {
            username_template: country.map(|_| "{user}-country-{country}".into()),
            country: country.map(Into::into),
            ..ProxyParams::default()
        },
        fallback_direct: false,
    };
    let key = |spec| ProxyHop::new(spec).unwrap().pool_key();
    let base = key(spec(ProxyKind::HttpConnect, 443, true, 1, Some("de")));
    assert_eq!(
        base,
        key(spec(ProxyKind::HttpConnect, 443, true, 1, Some("de")))
    );
    assert_eq!(base.item, Some(ItemId::from_u128(1)));
    let others = [
        (
            "country",
            spec(ProxyKind::HttpConnect, 443, true, 1, Some("us")),
        ),
        (
            "no parameters",
            spec(ProxyKind::HttpConnect, 443, true, 1, None),
        ),
        (
            "protocol",
            spec(ProxyKind::Socks5, 443, true, 1, Some("de")),
        ),
        (
            "port",
            spec(ProxyKind::HttpConnect, 1080, true, 1, Some("de")),
        ),
        (
            "login item",
            spec(ProxyKind::HttpConnect, 443, true, 2, Some("de")),
        ),
        (
            "tls and login",
            spec(ProxyKind::HttpConnect, 443, false, 1, None),
        ),
    ];
    for (part, other) in others {
        assert_ne!(base, key(other), "a key that differs only by {part}");
    }
}
