//! Two enrolments in one daemon: org A's tunnel never reaches org B's secrets, transfers, replay
//! record or pause. Each check is one a shared map keyed by a cloud-chosen name would fail.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Drives the daemon over its Unix socket; the Windows named pipe is not built yet.
#![cfg(unix)]

mod support;

use serde_json::json;
use support::exec::{CONNECTION, sql_exec, sql_login};
use support::node::{Device, envelope};
use support::seed::{Seeded, enrol, mark_local};
use support::{ORG_A, ORG_B, World};

/// Accepts both tunnels and tells them apart by the identity key their token was minted for.
async fn both(world: &World, a: &Seeded) -> (Device, Device) {
    let first = world.node.accept().await;
    let second = world.node.accept().await;
    if world.cloud.minted_for(&first.bearer) == Some(a.identity_spki.clone()) {
        (first, second)
    } else {
        (second, first)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn org_a_never_reaches_org_b() {
    let world = World::new().await;
    let a = enrol(&world, "acme", ORG_A, Vec::new());
    let b = enrol(&world, "bravo", ORG_B, Vec::new());
    mark_local(&world, &a, CONNECTION);
    mark_local(&world, &b, CONNECTION);
    let helper = world.start();
    let (mut on_a, mut on_b) = both(&world, &a).await;
    assert_ne!(on_a.bearer, on_b.bearer);
    assert_eq!(
        world.cloud.minted_for(&on_b.bearer),
        Some(b.identity_spki.clone())
    );

    // Org B's request on A's tunnel, and an A request carrying B's wrap: neither opens.
    let item_b = sql_login(ORG_B, &b.vault, 1, "app", "app", "not-a-real-password-003");
    let reply = on_a
        .request(envelope(
            "exec",
            sql_exec(ORG_B, item_b.clone(), 1, "SELECT 1", false),
        ))
        .await;
    assert_eq!(reply["body"]["code"], "X_BROKER_REQUEST_INVALID", "{reply}");
    let reply = on_a
        .request(envelope(
            "exec",
            sql_exec(ORG_A, item_b.clone(), 1, "SELECT 1", false),
        ))
        .await;
    assert_eq!(reply["body"]["code"], "X_SECRET_DECRYPT_FAILED", "{reply}");
    let wrapped_to_b = sql_login(ORG_A, &b.vault, 1, "app", "app", "not-a-real-password-003");
    let reply = on_a
        .request(envelope(
            "exec",
            sql_exec(ORG_A, wrapped_to_b, 1, "SELECT 1", false),
        ))
        .await;
    assert_eq!(reply["body"]["code"], "X_SECRET_DECRYPT_FAILED", "{reply}");
    // The same item opens on B's own tunnel (it then fails to dial port 1, after decrypting).
    let reply = on_b
        .request(envelope(
            "exec",
            sql_exec(ORG_B, item_b, 1, "SELECT 1", false),
        ))
        .await;
    assert_ne!(reply["body"]["code"], "X_SECRET_DECRYPT_FAILED", "{reply}");

    // Separate replay records: one request id, once on each.
    let item_a = sql_login(ORG_A, &a.vault, 1, "app", "app", "not-a-real-password-003");
    let call_a = sql_exec(ORG_A, item_a, 1, "SELECT 1", false);
    let mut call_b = call_a.clone();
    call_b["org"] = json!(ORG_B);
    call_b["items"] = json!([sql_login(
        ORG_B,
        &b.vault,
        1,
        "app",
        "app",
        "not-a-real-password-003"
    )]);
    let first = on_a.request(envelope("exec", call_a.clone())).await;
    assert_ne!(first["body"]["code"], "X_BROKER_REQUEST_REPLAYED");
    let other = on_b.request(envelope("exec", call_b)).await;
    assert_ne!(
        other["body"]["code"], "X_BROKER_REQUEST_REPLAYED",
        "{other}"
    );
    let again = on_a.request(envelope("exec", call_a)).await;
    assert_eq!(again["body"]["code"], "X_BROKER_REQUEST_REPLAYED");

    // Separate transfers: a transfer completed on A cannot be taken on B.
    let piece = json!({ "xfer": "shared-name", "seq": 0, "last": true, "data_b64": "e30=" });
    assert_eq!(on_a.request(envelope("chunk", piece)).await["ok"], true);
    let taken = on_b
        .request(envelope("exec", json!({ "xfer": "shared-name" })))
        .await;
    assert_eq!(taken["code"], "X_HELPER_FRAME_TOO_LARGE", "{taken}");

    // Both online, each its own row.
    let status = helper.ask("status").await;
    let rows = status["enrolments"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|row| row["tunnel"] == "online"), "{status}");
    assert!(helper.stop().await.success());

    // Separate pause: org A paused (its `paused` file, as `105/14` writes it), org B not.
    std::fs::write(world.state().join("acme/paused"), "pause-1").unwrap();
    let helper = world.start();
    let (mut on_a, mut on_b) = both(&world, &a).await;
    let item_a = sql_login(ORG_A, &a.vault, 1, "app", "app", "not-a-real-password-003");
    let paused = on_a
        .request(envelope(
            "exec",
            sql_exec(ORG_A, item_a, 1, "SELECT 1", false),
        ))
        .await;
    assert_eq!(paused["code"], "X_HELPER_PAUSED", "{paused}");
    assert_eq!(on_a.request(envelope("ping", json!({}))).await["ok"], true);
    let item_b = sql_login(ORG_B, &b.vault, 1, "app", "app", "not-a-real-password-003");
    let running = on_b
        .request(envelope(
            "exec",
            sql_exec(ORG_B, item_b, 1, "SELECT 1", false),
        ))
        .await;
    assert_eq!(running["ok"], true, "{running}");
    assert_ne!(running["code"], "X_HELPER_PAUSED");
    let status = helper.ask("status").await;
    let paused_rows: Vec<_> = status["enrolments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["org"].clone(), r["paused"].clone()))
        .collect();
    assert!(
        paused_rows.contains(&(json!("acme"), json!(true))),
        "{status}"
    );
    assert!(
        paused_rows.contains(&(json!("bravo"), json!(false))),
        "{status}"
    );
    assert!(helper.stop().await.success());
}
