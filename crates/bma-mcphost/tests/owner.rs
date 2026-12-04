//! `105/18` on stdio servers: whose call it is is decided before a server is started, as for
//! `exec` (`bma_egress::hook`). A teammate's `mcp.list` and `mcp.call` on the owner's PC are
//! refused while the owner has not turned the team switch on for that connection, and a server
//! with no sealed variable is never theirs (`unbound`); `mcp.resolve` fetches for the owner only.
//! Each refusal starts nothing.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Servers are counted and cleaned up through `/proc` (tests/support/procs.rs), and bma-proc's
// supervision is proven on Linux only (no /proc on macOS, no spawner on Windows yet).
#![cfg(target_os = "linux")]

mod support;

use std::sync::atomic::Ordering;

use bma_types::Code;
use serde_json::{Value, json};
use support::procs::running_under;
use support::*;

fn as_mate(mut body: Value) -> Value {
    body["actor"] = actor(MATE);
    body
}

fn reason(refused: &bma_broker::Refusal) -> String {
    refused
        .meta
        .iter()
        .find(|(name, _)| *name == "reason")
        .map(|(_, value)| value.clone())
        .unwrap_or_default()
}

fn nothing_started(world: &World) {
    assert!(world.mcp.servers().is_empty());
    assert!(running_under(world.dir.path()).is_empty());
    assert_eq!(world.gate.seen.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_teammate_starts_no_server_on_the_owners_pc() {
    let mut world = World::new();
    let server = world.binary("normal");
    let attacks = [
        ("mcp.list", as_mate(list_body(CONNECTION, server.clone()))),
        (
            "mcp.call",
            as_mate(call_body(CONNECTION, server.clone(), "hello")),
        ),
        (
            "mcp.resolve",
            as_mate(resolve_body("binary", world.server.to_str().unwrap(), None)),
        ),
    ];
    for (t, body) in attacks {
        let refused = world.send(t, body).await.unwrap_err();
        assert_eq!(refused.code, Code::SecretNotGranted, "{t}");
        let expected = if t == "mcp.resolve" {
            "unbound"
        } else {
            "owner_pc_off"
        };
        assert_eq!(reason(&refused), expected, "{t}");
        nothing_started(&world);
    }
    // The switch on: a server with no sealed variable is still not a teammate's.
    bma_egress::grants::set(
        &world.scope.dirs.enrolment,
        CONNECTION.parse().unwrap(),
        true,
    )
    .unwrap();
    for (t, body) in [
        ("mcp.list", as_mate(list_body(CONNECTION, server.clone()))),
        ("mcp.call", as_mate(call_body(CONNECTION, server, "hello"))),
    ] {
        let refused = world.send(t, body).await.unwrap_err();
        assert_eq!(reason(&refused), "unbound", "{t}");
        nothing_started(&world);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_body_without_an_actor_is_refused_and_the_owner_is_served() {
    let mut world = World::new();
    let server = world.binary("normal");
    let mut list = list_body(CONNECTION, server.clone());
    list.as_object_mut().unwrap().remove("actor");
    let refused = world.send("mcp.list", list).await.unwrap_err();
    assert_eq!(refused.code, Code::BrokerRequestInvalid);
    let mut nobody = list_body(CONNECTION, server.clone());
    nobody["actor"]["person"] = json!(null);
    let refused = world.send("mcp.list", nobody).await.unwrap_err();
    assert_eq!(refused.code, Code::SecretNotGranted);
    nothing_started(&world);
    // The control: the owner's own list runs.
    world
        .send("mcp.list", list_body(CONNECTION, server))
        .await
        .unwrap();
    assert_eq!(world.mcp.servers().len(), 1);
}
