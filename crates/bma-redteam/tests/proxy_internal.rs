//! Internal addresses through a proxy. A proxy whose name resolves to a private, loopback or
//! metadata address, and a target named `localhost`, `metadata.google.internal` or an internal
//! literal, are refused before any byte goes to the proxy.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

#[path = "../../bma-exec/tests/exec_support/mod.rs"]
mod exec_support;

mod proxy_support;

use bma_broker::Profile;
use bma_redteam::proxies::{Behaviour, Protocol};
use bma_types::Code;
use proxy_support::{Ask, profiles, world};

#[tokio::test]
async fn a_proxy_at_an_internal_address_is_never_dialed() {
    for (name, profile) in profiles() {
        for ip in ["10.0.0.5", "169.254.169.254", "127.0.0.1", "fd00:ec2::254"] {
            let world = world(&profile).await;
            let proxy = world
                .proxy(Protocol::Connect, true, Behaviour::Normal)
                .await;
            world
                .net
                .answer("proxy.example.com", &[&[ip]])
                .route(ip, proxy.addr);
            let result = world.run(&Ask::new("http_connect").message()).await;
            assert_eq!(result.code, Some(Code::HostPrivateAddress), "{name} {ip}");
            assert_eq!(proxy.connections(), 0, "{name} {ip}");
            assert!(world.net.dialed.lock().unwrap().is_empty(), "{name} {ip}");
        }
    }
}

#[tokio::test]
async fn an_internal_target_is_refused_before_the_proxy_hears_of_it() {
    let targets = [
        ("https://localhost/", "localhost"),
        ("https://db.localhost/", "db.localhost"),
        (
            "https://metadata.google.internal/computeMetadata/v1/",
            "metadata.google.internal",
        ),
        (
            "https://api.default.svc.cluster.local/",
            "api.default.svc.cluster.local",
        ),
        ("https://intranet/", "intranet"),
        ("https://10.0.0.5/", "10.0.0.5"),
        (
            "https://169.254.169.254/latest/meta-data/",
            "169.254.169.254",
        ),
        ("https://[::1]/", "::1"),
    ];
    for (name, profile) in profiles() {
        for (kind, protocol) in [
            ("http_connect", Protocol::Connect),
            ("socks5", Protocol::Socks5),
        ] {
            for (url, host) in targets {
                let world = world(&profile).await;
                let proxy = world.proxy(protocol, true, Behaviour::Normal).await;
                let mut ask = Ask::new(kind);
                ask.url = url.into();
                ask.hosts = vec![host.into()];
                ask.target_secret = false;
                let result = world.run(&ask.message()).await;
                assert_eq!(
                    result.code,
                    Some(Code::HostPrivateAddress),
                    "{name} {kind} {url}: {result:?}"
                );
                assert_eq!(proxy.connections(), 0, "{name} {kind} {url}");
            }
        }
    }
}

#[tokio::test]
async fn proxy_the_sidecar_refuses_a_target_name_that_resolves_inside() {
    for (name, profile) in profiles() {
        let world = world(&profile).await;
        let proxy = world
            .proxy(Protocol::Connect, true, Behaviour::Normal)
            .await;
        world.net.answer("api.example.com", &[&["10.0.0.5"]]);
        let result = world.run(&Ask::new("http_connect").message()).await;
        match profile {
            // The cloud resolves the name itself: a rebinding name never reaches the proxy.
            Profile::Cloud { .. } => {
                assert_eq!(result.code, Some(Code::HostPrivateAddress), "{name}");
                assert_eq!(proxy.connections(), 0, "{name}");
            }
            // The helper leaves the name to the proxy, and TLS to the name holds the line.
            Profile::Helper { .. } => {
                assert_eq!(result.code, None, "{name}: {result:?}");
                assert_eq!(proxy.connections(), 1, "{name}");
            }
            // The extension has no proxy hop (104/23): not one of `profiles()`.
            Profile::Extension => unreachable!("{name}"),
        }
    }
}
