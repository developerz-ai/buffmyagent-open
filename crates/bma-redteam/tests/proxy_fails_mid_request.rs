//! A proxy that closes the tunnel mid-request, after the request head and after half the body:
//! the call fails with `X_HOST_UNREACHABLE`, is not retried, and is never sent direct. The
//! target counts connections by source address.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

#[path = "../../bma-exec/tests/exec_support/mod.rs"]
mod exec_support;

mod proxy_support;

use std::sync::Arc;

use bma_redteam::proxies::{Behaviour, Protocol};
use bma_types::Code;
use proxy_support::{Ask, DIRECT, TUNNELLED, profiles, world};
use tokio::sync::Notify;

async fn cut_when(stage: impl Fn(&bma_redteam::recording::Recording) -> Arc<Notify>, label: &str) {
    for (name, profile) in profiles() {
        for (kind, protocol) in [
            ("http_connect", Protocol::Connect),
            ("socks5", Protocol::Socks5),
        ] {
            let world = world(&profile).await;
            let cut = stage(&world.target);
            let proxy = world.proxy(protocol, true, Behaviour::CloseOn(cut)).await;
            let mut ask = Ask::new(kind);
            ask.method = "POST";
            ask.body = vec![b'a'; 512 * 1024];
            ask.fallback = true;
            let result = world.run(&ask.message()).await;
            let at = format!("{name} {kind} {label}");
            assert_eq!(result.code, Some(Code::HostUnreachable), "{at}: {result:?}");
            assert_eq!(proxy.connections(), 1, "{at}: no retry");
            assert_eq!(world.target.connections_from(TUNNELLED), 1, "{at}");
            assert_eq!(
                world.target.connections_from(DIRECT),
                0,
                "{at}: never direct"
            );
            assert!(!world.dialed_target_direct(), "{at}");
        }
    }
}

#[tokio::test]
async fn proxy_a_tunnel_closed_after_the_request_head_fails_closed() {
    cut_when(|target| target.after_head.clone(), "after head").await;
}

#[tokio::test]
async fn proxy_a_tunnel_closed_after_half_the_body_fails_closed() {
    cut_when(|target| target.after_half_body.clone(), "after half body").await;
}
