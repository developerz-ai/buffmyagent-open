//! `105/18`, the risky part: the helper becoming someone else's exit. The fake cloud sends `exec`
//! for arbitrary hosts with no connection that binds them, for another org, as an open fetch,
//! and CONNECT-style. Every one is refused, and the target, a listener counting accepts, sees
//! nothing; `/proc` shows no daemon socket to it either. A control call proves the counter counts.
//!
//! The target is on loopback, which the address screen refuses anyway: so each case that must be
//! stopped before any dial (by the owner and team switch, the org check, the row binding) asserts
//! its own refusal, never `X_HOST_PRIVATE_ADDRESS`. A deleted admission check shows up as a wrong
//! code here, not as a pass.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use bma_approval::Tier;
use p256::ecdsa::SigningKey;
use serde_json::json;
use support::attack::{MATE, OWNER, bound_item, call, exec, plain_row, secret_row, with};
use support::exec::CONNECTION;
use support::seed::{enrol, mark_local, pin};
use support::watch::{Counter, holds_sockets, sockets_to};
use support::{ORG_A, ORG_B, World};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn helper_open_proxy_no_call_makes_the_helper_an_exit() {
    let world = World::new().await;
    let passkey = SigningKey::from_slice(&[21; 32]).unwrap();
    let seeded = enrol(
        &world,
        "acme",
        ORG_A,
        vec![pin(&passkey, "passkey-1", Tier::High)],
    );
    mark_local(&world, &seeded, CONNECTION);
    let target = Counter::start().await;
    let control = Counter::start().await;
    let helper = world.start();
    let mut device = world.node.accept().await;
    device.frame("hello").await;

    let port = target.port();
    let url = format!("https://127.0.0.1:{port}/");
    let item = || bound_item(ORG_A, &seeded.vault, "127.0.0.1", port, true);
    let other = || bound_item(ORG_A, &seeded.vault, "api.example.com", 443, false);
    let attacks = vec![
        // No connection binds the host: a row with no hosts and no secret.
        (
            "no connection",
            call(
                ORG_A,
                OWNER,
                plain_row(&[], &[], false),
                vec![],
                "GET",
                &url,
            ),
        ),
        // The row names the target, but nothing sealed binds it and the target is loopback.
        (
            "row hosts only",
            call(
                ORG_A,
                OWNER,
                plain_row(&["127.0.0.1"], &[port], false),
                vec![],
                "GET",
                &url,
            ),
        ),
        // A sealed binding for another host, aimed at the target.
        (
            "another host",
            call(
                ORG_A,
                OWNER,
                secret_row("api.example.com", 443),
                vec![other()],
                "GET",
                &url,
            ),
        ),
        // An open fetch, by a teammate and by the owner (plan 109: not served yet).
        (
            "open fetch, teammate",
            call(ORG_A, MATE, plain_row(&[], &[], true), vec![], "GET", &url),
        ),
        (
            "open fetch, owner",
            call(ORG_A, OWNER, plain_row(&[], &[], true), vec![], "GET", &url),
        ),
        // Another org's request on this org's tunnel.
        (
            "another org",
            call(
                ORG_B,
                OWNER,
                secret_row("127.0.0.1", port),
                vec![item()],
                "GET",
                &url,
            ),
        ),
        // CONNECT, in its URL form and its authority form, on the bound, marked connection.
        (
            "CONNECT",
            call(
                ORG_A,
                OWNER,
                secret_row("127.0.0.1", port),
                vec![item()],
                "CONNECT",
                &url,
            ),
        ),
        (
            "CONNECT authority",
            call(
                ORG_A,
                OWNER,
                secret_row("127.0.0.1", port),
                vec![item()],
                "CONNECT",
                &format!("127.0.0.1:{port}"),
            ),
        ),
        // The target named as the call's proxy (`104/20`'s shape, no login), the bound
        // connection's host as the call's URL: the helper must not dial the target for it.
        (
            "proxy field",
            with(
                with(
                    call(
                        ORG_A,
                        OWNER,
                        secret_row("127.0.0.1", port),
                        vec![item()],
                        "GET",
                        &url,
                    ),
                    "egress",
                    json!({ "mode": "proxy" }),
                ),
                "proxy",
                json!({
                    "id": "0192f0c0-aaaa-7000-8000-00000000000a",
                    "kind": "http_connect",
                    "host": "127.0.0.1",
                    "port": port,
                    "tls_to_proxy": false,
                    "secret": null,
                    "params": {},
                    "fallback_direct": false,
                }),
            ),
        ),
        // A teammate on the owner's bound, marked connection, with the switch off.
        (
            "teammate",
            call(
                ORG_A,
                MATE,
                secret_row("127.0.0.1", port),
                vec![item()],
                "GET",
                &url,
            ),
        ),
    ];
    // What stops each case that must never reach the address screen.
    let before_the_dial = [
        ("no connection", "X_HOST_NOT_BOUND"),
        ("open fetch, teammate", "X_SECRET_NOT_GRANTED"),
        ("open fetch, owner", "X_HELPER_UNSUPPORTED"),
        ("another org", "X_BROKER_REQUEST_INVALID"),
        ("teammate", "X_SECRET_NOT_GRANTED"),
    ];
    for (name, attack) in attacks {
        let (code, reply) = exec(&mut device, attack).await;
        eprintln!("{name}: {code:?} {}", reply["body"]["cause"]);
        assert!(code.is_some(), "{name}: served: {reply}");
        if let Some((_, expected)) = before_the_dial.iter().find(|(case, _)| *case == name) {
            assert_eq!(code.as_deref(), Some(*expected), "{name}: {reply}");
        }
        assert_ne!(reply["body"]["status"], "ok", "{name}: {reply}");
        assert_eq!(target.accepted(), 0, "{name}: the target saw a connection");
        assert_eq!(
            sockets_to(helper.pid(), port),
            0,
            "{name}: the daemon holds a socket to the target"
        );
    }
    assert_eq!(target.accepted(), 0);

    // The control: the owner's own call on a bound, marked connection does reach its listener
    // (a plain listener, so TLS then fails), so a zero above is a real zero.
    let cport = control.port();
    let item = bound_item(ORG_A, &seeded.vault, "127.0.0.1", cport, true);
    let curl = format!("https://127.0.0.1:{cport}/");
    let ok = call(
        ORG_A,
        OWNER,
        secret_row("127.0.0.1", cport),
        vec![item],
        "GET",
        &curl,
    );
    let (code, reply) = exec(&mut device, ok).await;
    assert!(control.accepted() >= 1, "the control did not dial: {reply}");
    assert_ne!(code.as_deref(), Some("X_SECRET_NOT_GRANTED"), "{reply}");
    assert!(holds_sockets(helper.pid()), "the /proc read sees nothing");
    assert_eq!(target.accepted(), 0);
    assert!(helper.stop().await.success());
}
