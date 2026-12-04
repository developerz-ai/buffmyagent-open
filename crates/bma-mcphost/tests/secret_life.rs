//! A warm server never outlives its secrets: once one has expired or been revoked, the next call
//! stops the server and is refused. And an approval is spent only once the server is up, so a
//! start that fails never wastes it. This file moves the executor's clock: it is its own binary.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Servers are counted and cleaned up through `/proc` (tests/support/procs.rs), and bma-proc's
// supervision is proven on Linux only (no /proc on macOS, no spawner on Windows yet).
#![cfg(target_os = "linux")]

mod support;

use bma_types::{Code, ConnectionId};
use bma_vault::Injection;
use serde_json::{Value, json};
use support::procs::in_session;
use support::*;

fn with_expiring_secret(world: &World, expires_at: u64) -> Value {
    let marker = bma_exec::stdio_env::marker(CONNECTION.parse::<ConnectionId>().unwrap());
    let item = item_id(5);
    let mut server = world.binary("normal");
    server["env"] = json!([{
        "name": "API_TOKEN", "reference": "bma://token", "item": item.to_string(),
        "expires_at": expires_at,
    }]);
    let mut body = call_body(CONNECTION, server, "hello");
    body["items"] = json!([sealed(
        item,
        canary().as_bytes(),
        &[&marker],
        Injection::Env {
            name: "API_TOKEN".into()
        },
    )]);
    body
}

#[tokio::test(flavor = "multi_thread")]
async fn a_warm_server_is_stopped_once_its_secret_expired() {
    set_exec_now(NOW);
    let mut world = World::new();
    world
        .send("mcp.call", with_expiring_secret(&world, NOW + 600))
        .await
        .unwrap();
    let pid = world.mcp.servers()[0].pid();
    set_exec_now(NOW + 700);
    let mut late = with_expiring_secret(&world, NOW + 600);
    late["exp"] = json!(NOW + 1000);
    let refused = world.send("mcp.call", late).await.unwrap_err();
    set_exec_now(NOW);
    assert_eq!(refused.code, Code::SecretExpired);
    assert!(
        in_session(pid).is_empty(),
        "the warm server kept the expired secret"
    );
    let list = world
        .send(
            "mcp.list",
            list_body(
                CONNECTION,
                with_expiring_secret(&world, NOW - 1)["server"].clone(),
            ),
        )
        .await
        .unwrap_err();
    assert_eq!(list.code, Code::SecretExpired);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_approval_is_not_spent_when_the_server_fails_to_start() {
    let limits = bma_mcphost::PoolLimits {
        start_timeout: std::time::Duration::from_millis(400),
        ..test_limits()
    };
    let mut world = World::with(limits, |_| {});
    let mut body = call_body(CONNECTION, world.binary("never"), "hello");
    body["approval"] = json!({ "kind": "test" });
    // Past the clock the other test of this binary moves, which runs at the same time.
    body["exp"] = json!(NOW + 10_000);
    let nonce = body["nonce"].as_str().unwrap().to_owned();
    let refused = world.send("mcp.call", body).await.unwrap_err();
    assert_eq!(refused.code, Code::HelperTimeout);
    // The nonce is still unspent: consuming it now works.
    world
        .host
        .exec
        .parts()
        .approvals
        .consume(org(), &nonce, NOW + 10_000)
        .unwrap();
}
