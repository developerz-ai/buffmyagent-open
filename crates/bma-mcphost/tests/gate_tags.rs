//! The sealed tags of a stdio call's secrets reach the gate (`105/09`, 104's built-in rules on
//! sealed tags: `payment.secret-tagged`, `deploy.secret-tagged`). They are read before anything
//! starts; a secret whose tags cannot be read refuses the call before the gate, and no server
//! starts.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Servers are counted and cleaned up through `/proc` (tests/support/procs.rs), and bma-proc's
// supervision is proven on Linux only (no /proc on macOS, no spawner on Windows yet).
#![cfg(target_os = "linux")]

mod support;

use std::sync::atomic::Ordering;

use bma_types::ConnectionId;
use bma_vault::Injection;
use serde_json::{Value, json};
use support::procs::running_under;
use support::*;

fn tagged_call(world: &World, sealed_for: &str, tags: &[&str]) -> Value {
    let marker = bma_exec::stdio_env::marker(sealed_for.parse::<ConnectionId>().unwrap());
    let item = item_id(3);
    let mut server = world.binary("normal");
    server["env"] = json!([
        { "name": "PAY_TOKEN", "reference": "bma://pay", "item": item.to_string() },
    ]);
    let mut body = call_body(CONNECTION, server, "hello");
    body["items"] = json!([sealed_tagged(
        item,
        canary().as_bytes(),
        &[&marker],
        Injection::Env {
            name: "PAY_TOKEN".into()
        },
        tags,
    )]);
    body
}

#[tokio::test(flavor = "multi_thread")]
async fn the_gate_sees_the_sealed_tags_of_the_calls_secrets() {
    let mut world = World::new();
    world.gate.refuse.store(true, Ordering::SeqCst);
    let body = tagged_call(&world, CONNECTION, &["payments", "production"]);
    world.send("mcp.call", body).await.unwrap_err();
    assert_eq!(
        world.gate.tags.lock().unwrap().clone(),
        [vec!["payments".to_owned(), "production".to_owned()]]
    );
    assert!(world.mcp.servers().is_empty());
    assert!(running_under(world.dir.path()).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_secret_whose_tags_cannot_be_read_refuses_before_the_gate() {
    let mut world = World::new();
    // Sealed for another connector: the resolver refuses it, so its tags are unknown.
    let body = tagged_call(&world, OTHER_CONNECTION, &["payments"]);
    let refused = world.send("mcp.call", body).await.unwrap_err();
    assert_eq!(refused.code, bma_types::Code::SecretBindingMismatch);
    assert_eq!(world.gate.seen.load(Ordering::SeqCst), 0);
    assert!(world.mcp.servers().is_empty());
    assert!(running_under(world.dir.path()).is_empty());
}
