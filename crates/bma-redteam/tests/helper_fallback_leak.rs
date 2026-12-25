//! `105/18`: a helper told to use a proxy that is down, with no fallback listed, fails closed and
//! the target sees no direct connection. The request is `104/20`'s shape: `egress.mode` `proxy`
//! (or `helper`, where the PC dials the proxy) and `proxy { id, kind, host, port, tls_to_proxy,
//! secret, fallback_direct: false }`, for both kinds.
//!
//! The dead proxy is on loopback. Without a login nothing binds it, so the proxy screen refuses
//! it as private before a dial (`X_HOST_PRIVATE_ADDRESS`). With a login sealed to that address
//! (`allow_private`), the helper dials it, finds nothing and answers `X_HOST_PROXY_UNREACHABLE`.
//! Either way the target counts no connection and the daemon holds no socket to the target or
//! to the proxy's port.

// The daemon's Unix socket, `/proc` and the fake cloud's device socket: Linux only.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use bma_approval::Tier;
use bma_vault::{Injection, ItemBinding};
use p256::ecdsa::SigningKey;
use serde_json::{Value, json};
use support::attack::{OWNER, bound_item, call, exec, secret_row, with};
use support::exec::{CONNECTION, sealed_as};
use support::seed::{enrol, mark_local, pin};
use support::watch::{Counter, DeadPort, sockets_to};
use support::{ORG_A, World};

/// The proxy connection's id: a UUID, as the schema asks.
const PROXY_ID: &str = "0192f0c0-aaaa-7000-8000-00000000000a";
/// The proxy login's sealed item.
const PROXY_ITEM: &str = "0192f0c0-7777-7000-8000-00000000000b";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn helper_fallback_leak_dead_proxy_never_goes_direct() {
    let world = World::new().await;
    let passkey = SigningKey::from_slice(&[24; 32]).unwrap();
    let seeded = enrol(
        &world,
        "acme",
        ORG_A,
        vec![pin(&passkey, "passkey-1", Tier::High)],
    );
    // The owner's own, bound, marked connection: a direct call would reach the target.
    mark_local(&world, &seeded, CONNECTION);
    let target = Counter::start().await;
    let dead = DeadPort::hold();
    let proxy = dead.port();
    let helper = world.start();
    let mut device = world.node.accept().await;
    device.frame("hello").await;

    let port = target.port();
    let url = format!("https://127.0.0.1:{port}/");
    let item = || bound_item(ORG_A, &seeded.vault, "127.0.0.1", port, true);
    // The proxy's login, sealed to the dead proxy's address.
    let login = |kind: &str| {
        let username = "not-a-real-user".to_owned();
        let inject = match kind {
            "socks5" => Injection::Socks5Userpass { username },
            _ => Injection::ProxyBasic { username },
        };
        let binding = ItemBinding {
            hosts: vec!["127.0.0.1".into()],
            ports: vec![proxy],
            allow_private: true,
            database: None,
        };
        let value = format!("{}-{}", "not-a-real", "proxy-password");
        sealed_as(
            PROXY_ITEM,
            ORG_A,
            &seeded.vault,
            value.as_bytes(),
            binding,
            inject,
        )
    };
    let attempt = |mode: &str, kind: &str, with_login: bool| {
        let mut items = vec![item()];
        let secret = if with_login {
            items.push(login(kind));
            json!({ "reference": "bma://proxy-login", "item": PROXY_ITEM })
        } else {
            Value::Null
        };
        let mut body = call(
            ORG_A,
            OWNER,
            secret_row("127.0.0.1", port),
            items,
            "GET",
            &url,
        );
        body = with(body, "egress", json!({ "mode": mode }));
        with(
            body,
            "proxy",
            json!({
                "id": PROXY_ID,
                "kind": kind,
                "host": "127.0.0.1",
                "port": proxy,
                "tls_to_proxy": with_login,
                "secret": secret,
                "params": {},
                "fallback_direct": false,
            }),
        )
    };
    for mode in ["proxy", "helper"] {
        for kind in ["http_connect", "socks5"] {
            // A screen refusal is `refused`; a proxy that cannot be reached is an `error`.
            for (with_login, expected, status) in [
                (false, "X_HOST_PRIVATE_ADDRESS", "refused"),
                (true, "X_HOST_PROXY_UNREACHABLE", "error"),
            ] {
                let at = format!("{mode} {kind} login={with_login}");
                let (code, reply) = exec(&mut device, attempt(mode, kind, with_login)).await;
                assert_eq!(code.as_deref(), Some(expected), "{at}: {reply}");
                assert_eq!(reply["body"]["status"], status, "{at}: {reply}");
                assert_eq!(target.accepted(), 0, "{at}: the call went direct: {reply}");
                assert_eq!(sockets_to(helper.pid(), port), 0, "{at}");
                assert_eq!(sockets_to(helper.pid(), proxy), 0, "{at}");
            }
        }
    }
    assert!(helper.stop().await.success());
}
