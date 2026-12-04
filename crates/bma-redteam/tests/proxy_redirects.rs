//! A proxy that tunnels to another host than the one asked: that host holds a valid certificate
//! for its own name only, so TLS to the asked name fails with `X_HOST_TLS` and it reads nothing.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

#[path = "../../bma-exec/tests/exec_support/mod.rs"]
mod exec_support;

mod proxy_support;

use bma_redteam::proxies::{Behaviour, Protocol};
use bma_redteam::recording::Recording;
use bma_types::Code;
use proxy_support::{Ask, profiles, world};

#[tokio::test]
async fn a_proxy_that_tunnels_elsewhere_fails_the_certificate_check() {
    for (name, profile) in profiles() {
        for (kind, protocol) in [
            ("http_connect", Protocol::Connect),
            ("socks5", Protocol::Socks5),
        ] {
            let world = world(&profile).await;
            let other = Recording::start(world.pki.server(&["other.example.com"], &[b"http/1.1"]))
                .await
                .unwrap();
            let _proxy = world
                .proxy(protocol, true, Behaviour::Redirect(other.addr))
                .await;
            let result = world.run(&Ask::new(kind).message()).await;
            assert_eq!(
                result.code,
                Some(Code::HostTls),
                "{name} {kind}: {result:?}"
            );
            assert_eq!(
                other.sources().len(),
                1,
                "{name} {kind}: the proxy did redirect"
            );
            assert!(other.heads().is_empty(), "{name} {kind}");
            assert!(world.target.sources().is_empty(), "{name} {kind}");
        }
    }
}
