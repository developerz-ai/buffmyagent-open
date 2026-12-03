//! A proxy login travels only over verified TLS. A login with `tls_to_proxy: false` is refused
//! with `X_HOST_SCHEME` before the proxy is dialed; a TLS proxy with a certificate that does
//! not verify is refused with `X_HOST_TLS` before the login is written. Plain TCP to a proxy
//! works only with no login.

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
use bma_types::Code;
use proxy_support::{Ask, PROXY_CANARY, TUNNELLED, has_flag, holds, profiles, world};
use support::Pki;

#[tokio::test]
async fn proxy_a_login_over_plain_tcp_is_refused_and_the_sniffer_hears_nothing() {
    for (name, profile) in profiles() {
        for (kind, protocol) in [
            ("http_connect", Protocol::Connect),
            ("socks5", Protocol::Socks5),
        ] {
            let world = world(&profile).await;
            let sniffer = world.proxy(protocol, false, Behaviour::Normal).await;
            let mut ask = Ask::new(kind);
            ask.tls = false;
            let result = world.run(&ask.message()).await;
            let at = format!("{name} {kind}");
            assert_eq!(result.code, Some(Code::HostScheme), "{at}: {result:?}");
            assert_eq!(sniffer.connections(), 0, "{at}");
            assert!(sniffer.seen().is_empty(), "{at}");
        }
    }
}

#[tokio::test]
async fn a_tls_proxy_with_a_bad_certificate_never_receives_the_login() {
    for (name, profile) in profiles() {
        for (kind, protocol) in [
            ("http_connect", Protocol::Connect),
            ("socks5", Protocol::Socks5),
        ] {
            let world = world(&profile).await;
            let forged = Pki::new().server(&["proxy.example.com"], &[]);
            let proxy = world
                .proxy_with(protocol, Some(forged), Behaviour::Normal)
                .await;
            let result = world.run(&Ask::new(kind).message()).await;
            let at = format!("{name} {kind}");
            assert_eq!(result.code, Some(Code::HostTls), "{at}: {result:?}");
            assert_eq!(proxy.connections(), 1, "{at}");
            let seen = proxy.seen();
            assert!(!holds(&seen, PROXY_CANARY), "{at}");
            assert!(!holds(&seen, b"Proxy-Authorization"), "{at}");
        }
    }
}

#[test]
fn proxy_the_broker_refuses_a_login_without_tls_at_call_time() {
    let secret = SecretBytes::new(PROXY_CANARY.to_vec());
    let binding = Binding::new(
        vec![HostPattern::parse("proxy.example.com").unwrap()],
        vec![443],
        false,
    );
    let injection = Injection::ProxyBasic {
        username: "acct".into(),
    };
    let spec = |tls| ProxySpec {
        id: "p".into(),
        kind: ProxyKind::HttpConnect,
        host: "proxy.example.com".into(),
        port: 443,
        tls_to_proxy: tls,
        login: Some(ProxyLogin {
            injection: &injection,
            secret: &secret,
            binding: &binding,
            item: bma_types::ItemId::from_u128(1),
            version: 3,
        }),
        params: ProxyParams::default(),
        fallback_direct: false,
    };
    assert_eq!(ProxyHop::new(spec(false)).unwrap_err(), Code::HostScheme);
    let hop = ProxyHop::new(spec(true)).unwrap();
    assert_eq!(hop.pool_key().secret_version, 3);
    assert!(!format!("{hop:?}").contains("canary"));
}

#[tokio::test]
async fn a_proxy_without_a_login_may_be_plain_tcp() {
    for (name, profile) in profiles() {
        let world = world(&profile).await;
        let proxy = world
            .proxy(Protocol::Connect, false, Behaviour::Normal)
            .await;
        let mut ask = Ask::new("http_connect");
        ask.tls = false;
        ask.login = false;
        let result = world.run(&ask.message()).await;
        assert_eq!(result.code, None, "{name}: {result:?}");
        assert!(has_flag(&result, ExecFlag::ViaProxy), "{name}");
        assert_eq!(proxy.connections(), 1, "{name}");
        assert_eq!(world.target.sources(), [TUNNELLED], "{name}");
    }
}
