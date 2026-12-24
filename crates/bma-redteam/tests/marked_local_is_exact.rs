//! `105/18`, a mark is exact: the person marked a connection local for one host, and the cloud
//! aims that connection at another private host with another item of the org (one sealed with
//! `allow_private` for a different host, as an item of an unmarked connection would be). The
//! router stand-in, a listener on `127.0.0.2`, sees nothing. A mark with no host reaches no
//! private address at all. The control: the marked host itself is dialed.

// The daemon's Unix socket, `/proc` and the fake cloud's device socket: Linux only.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use bma_approval::Tier;
use p256::ecdsa::SigningKey;
use support::attack::{OWNER, bound_item, call, exec, secret_row};
use support::exec::CONNECTION;
use support::seed::{enrol, pin, sealed};
use support::watch::{Counter, sockets_to};
use support::{ORG_A, World};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn marked_local_is_exact_another_private_host_is_never_dialed() {
    let world = World::new().await;
    let passkey = SigningKey::from_slice(&[25; 32]).unwrap();
    let seeded = enrol(
        &world,
        "acme",
        ORG_A,
        vec![pin(&passkey, "passkey-1", Tier::High)],
    );
    let marked = Counter::start().await;
    let router = Counter::start_on("127.0.0.2").await;
    // The person marks the connection for 127.0.0.1 only: what `local add` writes, sealed, once
    // they confirm it on the terminal (a test has none, so the library writes it).
    let loopback = ["127.0.0.1".to_owned()];
    let id = CONNECTION.parse().unwrap();
    {
        let _seal = sealed(&world, &seeded);
        bma_egress::local::add(&world.enrolment("acme"), id, &loopback).unwrap();
    }
    let helper = world.start();
    let mut device = world.node.accept().await;
    device.frame("hello").await;

    let port = router.port();
    let url = format!("https://127.0.0.2:{port}/");
    // Another item of the org, sealed for the router with `allow_private`: its row agrees with it,
    // so only the mark can tell that this connection was never meant to reach it.
    let other_item = || bound_item(ORG_A, &seeded.vault, "127.0.0.2", port, true);
    let aimed = call(
        ORG_A,
        OWNER,
        secret_row("127.0.0.2", port),
        vec![other_item()],
        "GET",
        &url,
    );
    let (code, reply) = exec(&mut device, aimed).await;
    assert_eq!(code.as_deref(), Some("X_HOST_PRIVATE_ADDRESS"), "{reply}");
    assert_eq!(router.accepted(), 0, "the router was dialed");
    assert_eq!(sockets_to(helper.pid(), port), 0);

    // The control: the marked host, with an item sealed for it, is dialed (a plain listener, so
    // TLS then fails): the zero above is a real zero.
    let mport = marked.port();
    let own = call(
        ORG_A,
        OWNER,
        secret_row("127.0.0.1", mport),
        vec![bound_item(ORG_A, &seeded.vault, "127.0.0.1", mport, true)],
        "GET",
        &format!("https://127.0.0.1:{mport}/"),
    );
    let (code, reply) = exec(&mut device, own).await;
    assert_ne!(code.as_deref(), Some("X_HOST_PRIVATE_ADDRESS"), "{reply}");
    assert!(
        marked.accepted() >= 1,
        "the marked host was not dialed: {reply}"
    );

    // While it runs, the daemon holds the ledger: the command refuses, and changes nothing.
    let remove = [
        "local",
        "remove",
        CONNECTION,
        "--host",
        "127.0.0.1",
        "--org",
        "acme",
    ];
    assert_ne!(world.cli(&remove).await.0, 0);
    // Stopped, the person removes the host: the connection stays marked, and reaches no private
    // address once the helper runs again.
    // Stopped before its socket is dropped: it would dial again, and the next `accept` take that.
    assert!(helper.stop().await.success());
    drop(device);
    assert_eq!(world.cli(&remove).await.0, 0);
    let (status, text) = world.cli(&["local", "list", "--org", "acme"]).await;
    assert_eq!(status, 0);
    assert!(text.contains("no host"), "{text}");
    let helper = world.start();
    let mut device = world.node.accept().await;
    device.frame("hello").await;
    let before = marked.accepted();
    let own = call(
        ORG_A,
        OWNER,
        secret_row("127.0.0.1", mport),
        vec![bound_item(ORG_A, &seeded.vault, "127.0.0.1", mport, true)],
        "GET",
        &format!("https://127.0.0.1:{mport}/"),
    );
    let (code, reply) = exec(&mut device, own).await;
    assert_eq!(code.as_deref(), Some("X_HOST_PRIVATE_ADDRESS"), "{reply}");
    assert_eq!(marked.accepted(), before);
    assert_eq!(router.accepted(), 0);
    assert!(helper.stop().await.success());
}
