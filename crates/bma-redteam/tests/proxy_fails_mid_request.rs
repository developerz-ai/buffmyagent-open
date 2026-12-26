//! A proxy that closes the tunnel mid-request, after the request head and after half the body:
//! the call fails with `X_HOST_UNREACHABLE`, is not retried, and is never sent direct. The
//! target counts connections by source address.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

#[path = "../../bma-exec/tests/exec_support/mod.rs"]
mod exec_support;

mod proxy_support;

use std::time::Duration;

use bma_redteam::proxies::{Behaviour, Protocol};
use bma_redteam::target::{Stage, Target};
use bma_types::Code;
use proxy_support::{Ask, DIRECT, TUNNELLED, profiles, world};
use tokio::time::timeout;

fn notification(target: &Target, stage: Stage) -> std::sync::Arc<tokio::sync::Notify> {
    match stage {
        Stage::Head => target.after_head.clone(),
        Stage::HalfBody => target.after_half_body.clone(),
    }
}

async fn cut_when(stage: Stage, label: &str) {
    for (name, profile) in profiles() {
        for (kind, protocol) in [
            ("http_connect", Protocol::Connect),
            ("socks5", Protocol::Socks5),
        ] {
            let world = world(&profile).await;
            let _hold = world.target.hold_after(stage).unwrap();
            let cut = notification(&world.target, stage);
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
    cut_when(Stage::Head, "after head").await;
}

#[tokio::test]
async fn proxy_a_tunnel_closed_after_half_the_body_fails_closed() {
    cut_when(Stage::HalfBody, "after half body").await;
}

#[tokio::test]
async fn proxy_target_waits_for_release_and_ordinary_requests_still_succeed() {
    for (_, profile) in profiles() {
        for (kind, protocol) in [
            ("http_connect", Protocol::Connect),
            ("socks5", Protocol::Socks5),
        ] {
            let world = world(&profile).await;
            let proxy = world.proxy(protocol, true, Behaviour::Normal).await;
            let mut ask = Ask::new(kind);
            ask.method = "POST";
            ask.body = vec![b'a'; 512 * 1024];
            for stage in [Stage::Head, Stage::HalfBody] {
                // Each execution needs its own request ID, including the ordinary call below.
                let message = ask.message();
                let mut hold = world.target.hold_after(stage).unwrap();
                let run = world.run(&message);
                tokio::pin!(run);
                timeout(Duration::from_secs(5), async {
                    tokio::select! {
                        reached = hold.reached() => reached.unwrap(),
                        result = &mut run => panic!("answered before release: {result:?}"),
                    }
                })
                .await
                .unwrap();
                assert!(timeout(Duration::from_millis(50), &mut run).await.is_err());
                hold.release();
                let result = timeout(Duration::from_secs(5), &mut run).await.unwrap();
                assert_eq!(result.code, None, "{result:?}");
            }
            let message = ask.message();
            let result = timeout(Duration::from_secs(5), world.run(&message))
                .await
                .unwrap();
            assert_eq!(result.code, None, "ordinary request: {result:?}");
            assert_eq!(proxy.connections(), 3);
            assert_eq!(world.target.connections_from(TUNNELLED), 3);
            assert_eq!(world.target.connections_from(DIRECT), 0);
            assert!(!world.dialed_target_direct());
        }
    }
}
