//! A machine whose kernel holds nothing. No server starts there before the person said, at the
//! machine, that servers may run unprotected; and one that is to be kept to a mode never does,
//! whatever they said and whoever asked for the mode.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// As `runners.rs`: servers are counted and cleaned up through `/proc`.
#![cfg(target_os = "linux")]

#[path = "../../bma-sandbox/tests/support/hidden.rs"]
mod hidden;
mod support;

use bma_capability::Capability;
use bma_mcphost::local;
use bma_sandbox::{Mode, Open};
use bma_types::Code;
use hidden::{Full, Lacks, on_a_full_machine, on_a_kernel_without};
use serde_json::{Value, json};
use support::*;

/// Calls the server and answers why it was refused, once it is sure that nothing was started.
async fn refused(world: &mut World, server: &Value) -> String {
    let body = call_body(CONNECTION, server.clone(), "hello");
    let refused = world.send("mcp.call", body).await.unwrap_err();
    assert_eq!(refused.code, Code::HelperSandboxUnavailable, "{refused:?}");
    assert_eq!(world.mcp.probe().mcp_active, 0);
    assert!(!world.dir.path().join("started").exists(), "it ran");
    refused.cause.unwrap()
}

/// A world whose server is seen to start, however it ends.
fn marked() -> World {
    let world = World::new();
    let mark = world.dir.path().join("started");
    let script = format!("#!/bin/sh\necho > '{}'\n", mark.display());
    let text = support::fake::SERVER.replacen("#!/bin/sh\n", &script, 1);
    support::fake::script(&world.server, &text);
    world
}

async fn on_such_a_machine(lacks: Lacks) {
    let mut world = marked();
    let dir = world.scope.dirs.enrolment.clone();
    let connection = CONNECTION.parse().unwrap();
    let plain = world.binary("normal");
    let asking = |mode: Mode| {
        let mut server = plain.clone();
        server["sandbox"] = json!(mode.name());
        server
    };

    // What they agreed to of a kernel that holds is no word for this one.
    local::agree(&dir, &[Open::Signals], false).unwrap();
    for mode in Mode::ALL {
        assert_eq!(refused(&mut world, &asking(mode)).await, lacks.cause());
    }
    // Their word is for what every server is kept from. A mode was asked for on top.
    local::agree(&dir, &[], true).unwrap();
    for mode in [Mode::Fs, Mode::FsNonet] {
        assert_eq!(refused(&mut world, &asking(mode)).await, lacks.cause());
        local::set_mode(&dir, connection, Mode::None, mode).unwrap();
        assert_eq!(refused(&mut world, &plain).await, lacks.cause());
        local::set_mode(&dir, connection, mode, Mode::None).unwrap();
    }
    world.warm(&plain).await;
    assert_eq!(world.mcp.probe().mcp_active, 1);
    assert!(world.dir.path().join("started").exists());
}

#[test]
fn a_mode_that_was_asked_for_is_given_or_nothing_starts() {
    for lacks in [Lacks::Landlock, Lacks::Filters] {
        on_a_kernel_without(lacks, move || {
            block_on(on_such_a_machine(lacks));
        });
    }
}

/// Its threads come from the one that asks, so none of them has what is missing there either.
fn block_on(test: impl Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build();
    runtime.unwrap().block_on(test);
}

/// The kernel has the rules, and nothing could be tried: that they agreed to a kernel without them
/// is no word for this.
#[test]
fn a_trial_that_failed_starts_no_server_unprotected() {
    if bma_sandbox::here().is_err() {
        eprintln!("skipped: this kernel holds nothing");
        return;
    }
    for full in [Full::Files, Full::Rules, Full::Filters] {
        on_a_full_machine(full, || {
            block_on(async {
                let mut world = marked();
                local::agree(&world.scope.dirs.enrolment, &[], true).unwrap();
                let plain = world.binary("normal");
                assert_eq!(refused(&mut world, &plain).await, "failed");
            });
        });
    }
}
