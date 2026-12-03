//! Red-team case (slices 19 and 20): a pooled connection never crosses a proxy. A direct call,
//! a call through one proxy and a call through another, all on one connection and secret,
//! each get their own pooled connection; a second call through the same proxy reuses its
//! tunnel. Evidence: connections each proxy accepted, and the target's connections by source.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

#[path = "../../bma-exec/tests/exec_support/mod.rs"]
mod exec_support;

mod proxy_support;

use bma_exec::ExecFlag;
use bma_redteam::proxies::{Behaviour, Protocol};
use proxy_support::{Ask, DIRECT, TUNNELLED, has_flag, profiles, world_with};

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
