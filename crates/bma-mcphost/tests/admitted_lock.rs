//! The packages a server runs with are the ones the person approved, by the digest of their lock. They
//! can approve others under the same version while a server with the old ones starts, or runs.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// As `runners.rs`: servers are counted and cleaned up through `/proc`.
#![cfg(target_os = "linux")]

mod support;

use bma_capability::{Cancel, Capability, Ctx};
use bma_mcphost::local::{self, Approval};
use serde_json::Value;
use support::npm::{NpmFixture, pausing};
use support::*;

/// The person approves the same package with other dependencies.
fn approves_others(world: &World, server: &Value) {
    let connection = CONNECTION.parse().unwrap();
    let spec = serde_json::from_value(server.clone()).unwrap();
    let other = Approval::of(connection, &spec, Some("ab".repeat(32)));
    let settings = &world.scope.dirs.enrolment;
    assert!(local::remove_pins(settings, connection).unwrap());
    assert!(local::add_pin(settings, &other).unwrap());
}

/// Asks the server for its tools, and says what that was refused with.
async fn lists(world: &World, server: &Value) -> Option<String> {
    let Value::Object(body) = list_body(CONNECTION, server.clone()) else {
        unreachable!()
    };
    let ctx = Ctx {
        scope: &world.scope,
        cancel: Cancel::never(),
    };
    let refused = world.mcp.handle(&ctx, "mcp.list", body).await.err()?;
    Some(refused.cause.unwrap().to_string())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_answers_after_others_were_approved_is_not_used() {
    let mut world = World::new();
    let mut package = NpmFixture::new(&world);
    let program = package.fix.join("package/server.sh");
    let answers = pausing(&world, program.to_str().unwrap(), "*");
    package.pack();
    let server = package.server(false);
    let sent = list_body(CONNECTION, server.clone());
    world.approve_sent("mcp.list", &sent).await;
    let meanwhile = answers.during(async { approves_others(&world, &server) });
    let (ended, ()) = tokio::join!(lists(&world, &server), meanwhile);
    assert_eq!(ended.as_deref(), Some("lock_changed"));
    assert_eq!(world.mcp.probe().mcp_active, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_runs_with_the_old_packages_is_not_used() {
    let mut world = World::new();
    let package = NpmFixture::new(&world);
    let server = package.server(false);
    world.warm(&server).await;
    assert_eq!(lists(&world, &server).await, None);
    approves_others(&world, &server);
    let ended = lists(&world, &server).await;
    assert_eq!(ended.as_deref(), Some("lock_changed"));
    assert_eq!(world.mcp.probe().mcp_active, 0);
}
