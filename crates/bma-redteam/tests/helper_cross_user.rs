//! `105/18` team switch: a teammate's call on the owner's connection is refused while the switch
//! is off (`X_SECRET_NOT_GRANTED`, reason `owner_pc_off`), served once the owner turns it on with
//! `buffmyagent egress grants on` at the machine, and then only for the sealed binding's hosts.

// The daemon's Unix socket, `/proc` and the fake cloud's device socket: Linux only.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bma_approval::Tier;
use p256::ecdsa::SigningKey;
use support::attack::{MATE, OWNER, bound_item, call, exec, plain_row, secret_row};
use support::exec::CONNECTION;
use support::pki::{Handler, serve};
use support::seed::{enrol, mark_local, pin, sealed};
use support::watch::Counter;
use support::{ORG_A, World};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn helper_cross_user_served_only_with_the_switch_on_and_bound_hosts() {
    let world = World::new().await;
    let passkey = SigningKey::from_slice(&[22; 32]).unwrap();
    let seeded = enrol(
        &world,
        "acme",
        ORG_A,
        vec![pin(&passkey, "passkey-1", Tier::High)],
    );
    mark_local(&world, &seeded, CONNECTION);
    let served = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&served);
    let handler: Handler = Arc::new(move |_| {
        count.fetch_add(1, Ordering::SeqCst);
        (200, Vec::new(), b"{}".to_vec())
    });
    let api = serve(world.pki.server("127.0.0.1"), handler).await;
    let other = Counter::start().await;
    let helper = world.start();
    let mut device = world.node.accept().await;
    device.frame("hello").await;

    let port = api.port();
    let url = format!("https://127.0.0.1:{port}/v1/x");
    let item = || bound_item(ORG_A, &seeded.vault, "127.0.0.1", port, true);
    let bound = |person| {
        call(
            ORG_A,
            person,
            secret_row("127.0.0.1", port),
            vec![item()],
            "GET",
            &url,
        )
    };

    // Off by default: refused before anything is opened or dialed.
    let (code, reply) = exec(&mut device, bound(MATE)).await;
    assert_eq!(code.as_deref(), Some("X_SECRET_NOT_GRANTED"), "{reply}");
    assert_eq!(reply["body"]["meta"]["reason"], "owner_pc_off", "{reply}");
    assert_eq!(served.load(Ordering::SeqCst), 0);
    // The owner is served all along.
    let (code, reply) = exec(&mut device, bound(OWNER)).await;
    assert_eq!(code, None, "{reply}");
    assert_eq!(served.load(Ordering::SeqCst), 1);

    // The person turns the switch on at the machine: the daemon is stopped (it holds the ledger
    // the sealed file is anchored in), the switch written as `egress grants on` writes it once
    // they confirm it on the terminal (a test has none), and the daemon started again.
    // Stopped before its socket is dropped: it would dial again, and the next `accept` take that.
    assert!(helper.stop().await.success());
    drop(device);
    {
        let _seal = sealed(&world, &seeded);
        let id = CONNECTION.parse().unwrap();
        bma_egress::grants::set(&world.enrolment("acme"), id, true).unwrap();
    }
    let helper = world.start();
    let mut device = world.node.accept().await;
    device.frame("hello").await;
    let (code, reply) = exec(&mut device, bound(MATE)).await;
    assert_eq!(code, None, "{reply}");
    assert_eq!(reply["body"]["http"]["status"], 200, "{reply}");
    assert_eq!(served.load(Ordering::SeqCst), 2);

    // Switched on, but only the sealed binding's hosts: another port on the same address, and
    // a row with no secret naming whatever the cloud likes, are refused and never dialed.
    let wide = format!("https://127.0.0.1:{}/", other.port());
    let off_binding = call(
        ORG_A,
        MATE,
        secret_row("127.0.0.1", port),
        vec![item()],
        "GET",
        &wide,
    );
    let (code, reply) = exec(&mut device, off_binding).await;
    // Refused by the sealed binding (its port), not by anything that comes later.
    assert_eq!(code.as_deref(), Some("X_HOST_NOT_BOUND"), "{reply}");
    let unbound = call(
        ORG_A,
        MATE,
        plain_row(&["127.0.0.1"], &[other.port()], false),
        vec![],
        "GET",
        &wide,
    );
    let (code, reply) = exec(&mut device, unbound).await;
    assert_eq!(code.as_deref(), Some("X_SECRET_NOT_GRANTED"), "{reply}");
    assert_eq!(reply["body"]["meta"]["reason"], "unbound", "{reply}");
    assert_eq!(other.accepted(), 0);

    // Off again, with the real command (it does not ask: it only narrows), the daemon stopped
    // first: refused again.
    let off = ["egress", "grants", "off", CONNECTION, "--org", "acme"];
    assert_ne!(
        world.cli(&off).await.0,
        0,
        "changed while the daemon holds the ledger"
    );
    // Stopped before its socket is dropped: it would dial again, and the next `accept` take that.
    assert!(helper.stop().await.success());
    drop(device);
    assert_eq!(world.cli(&off).await.0, 0);
    let helper = world.start();
    let mut device = world.node.accept().await;
    device.frame("hello").await;
    let (code, _) = exec(&mut device, bound(MATE)).await;
    assert_eq!(code.as_deref(), Some("X_SECRET_NOT_GRANTED"));
    assert_eq!(served.load(Ordering::SeqCst), 2);

    // Activity counted the two calls that ran, by connection and host only.
    let (status, text) = world.cli(&["egress", "activity", "--org", "acme"]).await;
    assert_eq!(status, 0);
    assert!(
        text.contains(CONNECTION) && text.contains("127.0.0.1"),
        "{text}"
    );
    assert!(text.contains("24h: 2 calls"), "{text}");
    assert!(!text.contains("/v1/x"), "{text}");
    assert!(helper.stop().await.success());
}
