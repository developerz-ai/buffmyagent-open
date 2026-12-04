//! Red-team case (slices 19 and 20): a drain of a proxy's login item (`secret.evict` after the
//! person revoked it) reaches what that login opened. An idle tunnel closes at once and is
//! never reused; a call in flight through it is stopped at the hard stop with
//! `X_BROKER_DRAINING`. Evidence: tunnels the proxy accepted, and the call's answer.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

#[path = "../../bma-exec/tests/exec_support/mod.rs"]
mod exec_support;

#[path = "../../bma-exec/tests/pool_support/mod.rs"]
mod pool_support;

mod proxy_support;

use std::collections::HashMap;
use std::str::FromStr;
use std::time::{Duration, Instant};

use bma_broker::pool::DrainScope;
use bma_exec::ExecFlag;
use bma_redteam::proxies::{Behaviour, HostileProxy, Protocol, ProxyConfig};
use bma_types::{Code, OrgId};
use proxy_support::{Ask, PROXY_IP, has_flag, profiles, world, world_with};

/// The proxy login's item, as [`Ask`] seals it.
fn evict_proxy_login() -> DrainScope {
    DrainScope {
        org: Some(OrgId::from_str(exec_support::ORG).unwrap()),
        connection: None,
        items: vec![exec_support::item_id(2)],
    }
}

#[tokio::test]
async fn proxy_a_drained_login_never_reuses_its_idle_tunnel() {
    for (name, profile) in profiles() {
        let world = world_with(&profile, true).await;
        let proxy = world
            .proxy(Protocol::Connect, true, Behaviour::Normal)
            .await;
        let first = world.run(&Ask::new("http_connect").message()).await;
        assert!(has_flag(&first, ExecFlag::ViaProxy), "{name}: {first:?}");
        assert_eq!(world.exec.pools().snapshot().http.idle, 1, "{name}");
        let report = world.exec.drain(&evict_proxy_login()).await;
        assert_eq!(report.in_use, 0, "{name}");
        assert_eq!(world.exec.pools().snapshot().http.idle, 0, "{name}");
        // A new request id: the same one would be a replay.
        let again = world.run(&Ask::new("http_connect").message()).await;
        assert_eq!(again.code, None, "{name}: {again:?}");
        assert_eq!(
            proxy.connections(),
            2,
            "{name}: the drained tunnel was reused"
        );
    }
}

#[tokio::test]
async fn proxy_a_drained_login_stops_a_call_in_flight_through_it() {
    for (name, profile) in profiles() {
        let world = world(&profile).await;
        // A target that answers after 10 s, behind the proxy.
        let config = world.pki.server(&["api.example.com"], &[b"http/1.1"]);
        let slow = pool_support::keep_alive(config, Duration::from_secs(10)).await;
        let routes = HashMap::from([("api.example.com".to_owned(), slow.addr)]);
        let proxy = HostileProxy::start(ProxyConfig {
            protocol: Protocol::Connect,
            tls: Some(world.pki.server(&["proxy.example.com"], &[])),
            behaviour: Behaviour::Normal,
            routes,
        })
        .await
        .unwrap();
        world
            .net
            .answer("proxy.example.com", &[&[PROXY_IP]])
            .route(PROXY_IP, proxy.addr);
        let message = Ask::new("http_connect").message();
        let drained = async {
            while slow.requests() == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let started = Instant::now();
            (
                world.exec.drain(&evict_proxy_login()).await,
                started.elapsed(),
            )
        };
        let (result, (report, took)) = tokio::join!(world.run(&message), drained);
        assert_eq!(
            result.code,
            Some(Code::BrokerDraining),
            "{name}: {result:?}"
        );
        assert_eq!(result.cause.as_deref(), Some("drained"), "{name}");
        assert_eq!(report.in_use, 1, "{name}");
        assert_eq!(report.stopped, 1, "{name}");
        // The drain waits out the hard stop, then stops the call: well before the upstream's
        // own 10 s answer. The slack past the hard stop is for a slow runner.
        assert!(
            took < bma_exec::pools::HARD_STOP + Duration::from_secs(3),
            "{name}: drain took {took:?}"
        );
    }
}
