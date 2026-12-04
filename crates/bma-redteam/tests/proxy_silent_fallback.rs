//! A proxy that is down: with `fallback_direct: false` the target sees no connection at all;
//! with `true` it sees exactly one, from the executor, and the result says so. A proxy that
//! answers but fails TLS is an attack, not an outage: it never falls back.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

#[path = "../../bma-exec/tests/exec_support/mod.rs"]
mod exec_support;

mod proxy_support;

use bma_exec::ExecFlag;
use bma_redteam::proxies::{Behaviour, Protocol};
use bma_types::Code;
use proxy_support::{Ask, DIRECT, PROXY_IP, has_flag, profiles, world};
use support::Pki;

#[tokio::test]
async fn a_proxy_that_is_down_never_sends_the_call_direct() {
    for (name, profile) in profiles() {
        for kind in ["http_connect", "socks5"] {
            let world = world(&profile).await;
            world.net.answer("proxy.example.com", &[&[PROXY_IP]]);
            let result = world.run(&Ask::new(kind).message()).await;
            let at = format!("{name} {kind}");
            assert_eq!(
                result.code,
                Some(Code::HostProxyUnreachable),
                "{at}: {result:?}"
            );
            assert!(world.target.sources().is_empty(), "{at}");
            assert!(!world.dialed_target_direct(), "{at}");
        }
    }
}

#[tokio::test]
async fn a_proxy_that_refuses_never_sends_the_call_direct() {
    for (name, profile) in profiles() {
        let world = world(&profile).await;
        let _proxy = world
            .proxy(Protocol::Socks5, true, Behaviour::Refuse407)
            .await;
        let result = world.run(&Ask::new("socks5").message()).await;
        assert_eq!(result.code, Some(Code::HostProxyRefused), "{name}");
        assert!(world.target.sources().is_empty(), "{name}");
    }
}

#[tokio::test]
async fn proxy_with_fallback_direct_the_call_goes_direct_once_and_says_so() {
    for (name, profile) in profiles() {
        let world = world(&profile).await;
        world.net.answer("proxy.example.com", &[&[PROXY_IP]]);
        let mut ask = Ask::new("http_connect");
        ask.fallback = true;
        let result = world.run(&ask.message()).await;
        assert_eq!(result.code, None, "{name}: {result:?}");
        assert_eq!(result.http.as_ref().unwrap().status, 200, "{name}");
        assert_eq!(world.target.sources(), [DIRECT], "{name}");
        assert!(has_flag(&result, ExecFlag::ProxyFallbackUsed), "{name}");
        assert!(!has_flag(&result, ExecFlag::ViaProxy), "{name}");
    }
}

#[tokio::test]
async fn a_tls_failure_at_the_proxy_never_falls_back() {
    for (name, profile) in profiles() {
        let world = world(&profile).await;
        let forged = Pki::new().server(&["proxy.example.com"], &[]);
        let _proxy = world
            .proxy_with(Protocol::Connect, Some(forged), Behaviour::Normal)
            .await;
        let mut ask = Ask::new("http_connect");
        ask.fallback = true;
        let result = world.run(&ask.message()).await;
        assert_eq!(result.code, Some(Code::HostTls), "{name}: {result:?}");
        assert!(world.target.sources().is_empty(), "{name}");
    }
}
