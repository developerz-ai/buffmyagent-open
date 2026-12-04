//! The live test of the proxy presets (104/20, "Provider presets"): one call through each
//! provider with a real account, on the real network, with the bundled roots. Ignored by
//! default and skipped unless credentials exist. Nothing here is committed data: the presets
//! come from the app's provider file and the target from the environment, so no provider host or
//! account is written into this public repository.
//!
//! ```text
//! BMA_LIVE_PROXY_PRESETS=<path to the app's provider presets, a JSON array>
//! BMA_LIVE_PROXY_TARGET=https://<a public endpoint that answers 200>
//! BMA_LIVE_PROXY_<ID>_USER=...  BMA_LIVE_PROXY_<ID>_PASSWORD=...   (ID upper case, - as _)
//! cargo test -p bma-broker --test live_proxies -- --ignored --nocapture
//! ```
//!
//! A preset whose call succeeds prints `tried <id> <unix seconds>`: the date its `tried_on`
//! takes in the provider file.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout
)]

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bma_broker::proxy::preset::ProxyPreset;
use bma_broker::{
    Binding, BoundUrl, Broker, Call, Direct, Flag, HickoryResolve, HostPattern, Injection, Limits,
    Profile, ProxyHop, ProxyKind, ProxyLogin, ProxySpec, Scope, SecretBytes, Trust,
};
use bytes::Bytes;
use http::Method;

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

#[tokio::test]
#[ignore = "needs provider accounts: BMA_LIVE_PROXY_* (see the module comment)"]
async fn each_preset_with_an_account_carries_a_call() {
    let (Some(path), Some(target)) = (var("BMA_LIVE_PROXY_PRESETS"), var("BMA_LIVE_PROXY_TARGET"))
    else {
        println!("skipped: BMA_LIVE_PROXY_PRESETS or BMA_LIVE_PROXY_TARGET is not set");
        return;
    };
    let presets: Vec<ProxyPreset> = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let url = BoundUrl::parse(&target).unwrap();
    let host = url.host().to_string();
    let target_binding = Binding::new(
        vec![HostPattern::parse(&host).unwrap()],
        vec![url.port()],
        false,
    );
    let broker = Broker {
        resolver: Arc::new(HickoryResolve::from_system().unwrap()),
        connect: Arc::new(Direct),
        trust: Trust::bundled().unwrap(),
        profile: Profile::Cloud { deny: Vec::new() },
    };
    let scope = Scope::default();
    let mut tried = 0;
    for preset in presets {
        let key = preset.id.to_ascii_uppercase().replace('-', "_");
        let (Some(user), Some(password)) = (
            var(&format!("BMA_LIVE_PROXY_{key}_USER")),
            var(&format!("BMA_LIVE_PROXY_{key}_PASSWORD")),
        ) else {
            println!("skipped {}: no account", preset.id);
            continue;
        };
        let injection = match preset.kind {
            ProxyKind::HttpConnect => Injection::ProxyBasic { username: user },
            ProxyKind::Socks5 => Injection::Socks5Userpass { username: user },
        };
        let secret = SecretBytes::new(password.into_bytes());
        let binding = Binding::new(
            vec![HostPattern::parse(&preset.host).unwrap()],
            vec![preset.port],
            false,
        );
        let hop = ProxyHop::new(ProxySpec {
            id: preset.id.clone(),
            kind: preset.kind,
            host: preset.host.clone(),
            port: preset.port,
            tls_to_proxy: preset.tls_to_proxy,
            login: Some(ProxyLogin {
                injection: &injection,
                secret: &secret,
                binding: &binding,
                item: bma_types::ItemId::from_u128(1),
                version: 1,
            }),
            params: preset.params(None, None, None).unwrap(),
            fallback_direct: false,
        })
        .unwrap();
        let call = Call {
            method: Method::GET,
            url: url.clone(),
            headers: Vec::new(),
            body: Bytes::new(),
            binding: &target_binding,
            scope: &scope,
            credential: None,
            approval: false,
            plan: None,
            gate_matched: false,
            limits: Limits::default(),
            session_tainted: false,
            time: SystemTime::now(),
        };
        let fetched = broker.fetch_via(call, Some(&hop)).await;
        let fetched = fetched.unwrap_or_else(|refusal| panic!("{}: {}", preset.id, refusal.code));
        assert_eq!(fetched.status, 200, "{}", preset.id);
        assert!(fetched.flags().contains(&Flag::ViaProxy), "{}", preset.id);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        println!("tried {} {}", preset.id, now.as_secs());
        tried += 1;
    }
    println!("{tried} preset(s) tried");
}
