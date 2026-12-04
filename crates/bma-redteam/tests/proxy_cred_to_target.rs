//! A normal proxy and a target that echoes every header: the target credential arrives inside
//! the target TLS and the proxy login never does; the proxy sees the login and never the target
//! credential. A redirect opens a new tunnel through the same proxy.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

#[path = "../../bma-exec/tests/exec_support/mod.rs"]
mod exec_support;

mod proxy_support;

use bma_exec::ExecFlag;
use bma_redteam::proxies::{Behaviour, Protocol};
use proxy_support::{
    Ask, DIRECT, PROXY_CANARY, PROXY_USER, TARGET_CANARY, TUNNELLED, has_flag, holds, profiles,
    world,
};

#[tokio::test]
async fn no_proxy_credential_reaches_the_target_and_no_target_credential_the_proxy() {
    for (name, profile) in profiles() {
        for (kind, protocol) in [
            ("http_connect", Protocol::Connect),
            ("socks5", Protocol::Socks5),
        ] {
            let world = world(&profile).await;
            let proxy = world.proxy(protocol, true, Behaviour::Normal).await;
            let result = world.run(&Ask::new(kind).message()).await;
            let at = format!("{name} {kind}");
            assert_eq!(result.code, None, "{at}: {result:?}");
            assert_eq!(result.http.as_ref().unwrap().status, 200, "{at}");
            assert!(has_flag(&result, ExecFlag::ViaProxy), "{at}");
            assert!(!has_flag(&result, ExecFlag::ProxyFallbackUsed), "{at}");
            let heads = world.target.heads().concat().to_ascii_lowercase();
            let bearer = format!(
                "authorization: bearer {}",
                String::from_utf8_lossy(TARGET_CANARY)
            );
            assert!(
                heads.contains(&bearer),
                "{at}: the target credential arrived"
            );
            assert!(!heads.contains("proxy-authorization"), "{at}");
            assert!(!holds(heads.as_bytes(), PROXY_CANARY), "{at}");
            assert!(!heads.contains(PROXY_USER), "{at}");
            let seen = proxy.seen();
            assert!(!holds(&seen, TARGET_CANARY), "{at}");
            assert!(!holds(&seen, b"authorization: Bearer"), "{at}");
            match protocol {
                Protocol::Connect => assert!(holds(&seen, b"Proxy-Authorization: Basic"), "{at}"),
                Protocol::Socks5 => assert!(holds(&seen, PROXY_CANARY), "{at}"),
            }
            assert_eq!(world.target.sources(), [TUNNELLED], "{at}");
            assert_eq!(world.target.connections_from(DIRECT), 0, "{at}");
        }
    }
}

#[tokio::test]
async fn proxy_a_redirect_opens_a_new_tunnel_through_the_same_proxy() {
    for (name, profile) in profiles() {
        let world = world(&profile).await;
        let proxy = world.proxy(Protocol::Socks5, true, Behaviour::Normal).await;
        let mut ask = Ask::new("socks5");
        ask.url = "https://api.example.com/redirect".into();
        let result = world.run(&ask.message()).await;
        assert_eq!(result.code, None, "{name}: {result:?}");
        assert!(
            result.http.as_ref().unwrap().final_url.ends_with("/done"),
            "{name}"
        );
        assert_eq!(proxy.connections(), 2, "{name}");
        assert_eq!(world.target.sources(), [TUNNELLED, TUNNELLED], "{name}");
        assert!(has_flag(&result, ExecFlag::ViaProxy), "{name}");
    }
}
