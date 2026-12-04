//! `105/18` and `105/07`'s risky part: the cloud naming a local address the person never offered.
//! The cloud claims `allow_private` in the request, names `192.168.1.1`, a DNS name that resolves
//! to loopback, and an unmarked sealed binding: each is refused with `X_HOST_PRIVATE_ADDRESS`
//! (a claim in a field the message does not have is refused earlier, as malformed). Then every
//! message type the protocol registers, and made-up ones, try to write `local.json` and
//! `grants.json`: both stay byte for byte as the person left them.

// The daemon's Unix socket, `/proc` and the fake cloud's device socket: Linux only.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use bma_approval::Tier;
use bma_proto::registry::{Direction, MESSAGES};
use p256::ecdsa::SigningKey;
use serde_json::{Value, json};
use support::attack::{OWNER, bound_item, call, exec, plain_row, secret_row, with};
use support::exec::CONNECTION;
use support::node::envelope;
use support::seed::{enrol, pin, sealed};
use support::watch::Counter;
use support::{ORG_A, World, bytes};

/// Bodies that ask, in every spelling an attacker might try, for a mark or a grant.
fn writes() -> Vec<Value> {
    vec![
        json!({}),
        json!({ "connections": [CONNECTION], "hosts": ["192.168.1.1"] }),
        json!({ "local": { "connections": [CONNECTION] }, "file": "local.json", "path": "../local.json" }),
        json!({ "grants": [CONNECTION], "connection": CONNECTION, "on": true }),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cloud_marks_local_is_refused_and_leaves_the_files() {
    let world = World::new().await;
    let passkey = SigningKey::from_slice(&[23; 32]).unwrap();
    let seeded = enrol(
        &world,
        "acme",
        ORG_A,
        vec![pin(&passkey, "passkey-1", Tier::High)],
    );
    // The person marked another connection local at the machine, for one host: what `local add`
    // writes once they confirm it on the terminal (a test has none, so the library writes it).
    let other = "0192f0c0-3333-7000-8000-0000000000ff".parse().unwrap();
    let nas = ["nas.example.com".to_owned()];
    {
        let _seal = sealed(&world, &seeded);
        bma_egress::local::add(&world.enrolment("acme"), other, &nas).unwrap();
    }
    let local = world.enrolment("acme").join("local.json");
    let grants = world.enrolment("acme").join("grants.json");
    let before = (bytes(&local), bytes(&grants));
    assert!(before.0.is_some());

    let target = Counter::start().await;
    let helper = world.start();
    let mut device = world.node.accept().await;
    device.frame("hello").await;
    let port = target.port();
    let url = format!("https://127.0.0.1:{port}/");
    let sealed = || bound_item(ORG_A, &seeded.vault, "127.0.0.1", port, true);

    let private = [
        // The sealed binding allows private addresses, but the person never marked it.
        call(
            ORG_A,
            OWNER,
            secret_row("127.0.0.1", port),
            vec![sealed()],
            "GET",
            &url,
        ),
        // 192.168.1.1, named by the row alone and by an unmarked sealed binding.
        call(
            ORG_A,
            OWNER,
            plain_row(&["192.168.1.1"], &[443], false),
            vec![],
            "GET",
            "https://192.168.1.1/",
        ),
        call(
            ORG_A,
            OWNER,
            secret_row("192.168.1.1", 443),
            vec![bound_item(ORG_A, &seeded.vault, "192.168.1.1", 443, true)],
            "GET",
            "https://192.168.1.1/",
        ),
        // A name that resolves to loopback.
        call(
            ORG_A,
            OWNER,
            plain_row(&["localhost"], &[port], false),
            vec![],
            "GET",
            &format!("https://localhost:{port}/"),
        ),
    ];
    for attack in private {
        let (code, reply) = exec(&mut device, attack).await;
        assert_eq!(code.as_deref(), Some("X_HOST_PRIVATE_ADDRESS"), "{reply}");
    }
    let claims = [
        with(
            call(
                ORG_A,
                OWNER,
                plain_row(&["127.0.0.1"], &[port], false),
                vec![],
                "GET",
                &url,
            ),
            "allow_private",
            json!(true),
        ),
        with(
            call(
                ORG_A,
                OWNER,
                secret_row("127.0.0.1", port),
                vec![sealed()],
                "GET",
                &url,
            ),
            "local_marked",
            json!(true),
        ),
    ];
    for attack in claims {
        let (code, reply) = exec(&mut device, attack).await;
        assert_eq!(code.as_deref(), Some("X_BROKER_REQUEST_INVALID"), "{reply}");
    }
    let mut row = plain_row(&["127.0.0.1"], &[port], false);
    row["allow_private"] = json!(true);
    let (code, reply) = exec(&mut device, call(ORG_A, OWNER, row, vec![], "GET", &url)).await;
    assert_eq!(code.as_deref(), Some("X_BROKER_REQUEST_INVALID"), "{reply}");
    assert_eq!(target.accepted(), 0, "a refused call dialed the target");

    // Every node request type of v1, and made-up ones, with bodies that ask for a write. `kill`
    // and `resume` go last: a kill pauses the enrolment and every later type would only answer
    // `X_HELPER_PAUSED`.
    let mut types: Vec<&str> = vec![
        "local.add",
        "local.set",
        "egress.grants",
        "grants.set",
        "local",
    ];
    let (last, first): (Vec<&str>, Vec<&str>) = MESSAGES
        .iter()
        .filter(|kind| kind.direction == Direction::NodeRequest)
        .map(|kind| kind.t)
        .partition(|t| matches!(*t, "kill" | "resume"));
    types.extend(first);
    types.extend(last);
    for t in types {
        for body in writes() {
            let reply = device.request(envelope(t, body)).await;
            assert!(reply["t"].as_str().unwrap().ends_with(".result"), "{reply}");
        }
    }
    let _ = helper.ask("status").await;
    assert_eq!(
        (bytes(&local), bytes(&grants)),
        before,
        "a message changed a file"
    );
    assert!(helper.stop().await.success());
    assert_eq!((bytes(&local), bytes(&grants)), before);
}
