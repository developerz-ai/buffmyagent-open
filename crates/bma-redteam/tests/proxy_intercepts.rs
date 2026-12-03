//! A proxy that terminates TLS with its own certificate: the executor refuses with `X_HOST_TLS`
//! before writing the request, so the proxy decrypts nothing and the target sees nothing.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

#[path = "../../bma-exec/tests/exec_support/mod.rs"]
mod exec_support;

mod proxy_support;

use bma_redteam::proxies::{Behaviour, Protocol};
use bma_types::Code;
use proxy_support::{Ask, TARGET_CANARY, holds, profiles, world};
use support::Pki;

#[tokio::test]
async fn an_intercepting_proxy_gets_no_target_credential() {
    for (name, profile) in profiles() {
        for (kind, protocol) in [
            ("http_connect", Protocol::Connect),
            ("socks5", Protocol::Socks5),
        ] {
            let world = world(&profile).await;
            let attacker = Pki::new();
            let forged = attacker.server(&["api.example.com"], &[b"http/1.1"]);
            let proxy = world
                .proxy(protocol, true, Behaviour::Intercept(forged))
                .await;
            let result = world.run(&Ask::new(kind).message()).await;
            assert_eq!(
                result.code,
                Some(Code::HostTls),
                "{name} {kind}: {result:?}"
            );
            assert_eq!(proxy.connections(), 1, "{name} {kind}");
            let seen = proxy.seen();
            assert!(!holds(&seen, TARGET_CANARY), "{name} {kind}");
            assert!(!holds(&seen, b"authorization: Bearer"), "{name} {kind}");
            assert!(world.target.sources().is_empty(), "{name} {kind}");
        }
    }
}
