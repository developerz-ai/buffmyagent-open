//! A project or run kill stops and counts the runner commands its requests started (`docker
//! pull` here), those its own cancel stopped first included, and leaves another project's alone
//! (`105/14`, review round 3).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Servers are counted and cleaned up through `/proc` (tests/support/procs.rs), and bma-proc's
// supervision is proven on Linux only (no /proc on macOS, no spawner on Windows yet).
#![cfg(target_os = "linux")]

mod support;

use std::path::PathBuf;
use std::time::Duration;

use bma_capability::{Cancel, Capability, Ctx, KillScope, Shutdown};
use serde_json::{Value, json};
use support::procs::until;
use support::*;

const P1: &str = "0192f0c0-2222-7000-8000-0000000000a1";
const P2: &str = "0192f0c0-2222-7000-8000-0000000000a2";

/// A world whose `docker pull` waits on a FIFO, and a call of project [`P1`] that pulls.
fn pulling_world() -> (World, Value, PathBuf) {
    let world = World::new();
    let digest = "cd".repeat(32);
    let gate = world.dir.path().join("pull.fifo");
    let docker = support::fake::DOCKER
        .replace(
            "@LOG@",
            world.dir.path().join("docker.log").to_str().unwrap(),
        )
        .replace("@SERVER@", world.server.to_str().unwrap())
        .replace("@DIGEST@", &digest)
        .replace("@GATE@", gate.to_str().unwrap())
        .replace(
            "@RMFAIL@",
            world.dir.path().join("rm.fail").to_str().unwrap(),
        );
    support::fake::script(&world.fakebin.join("docker"), &docker);
    let made = std::process::Command::new("mkfifo")
        .arg(&gate)
        .status()
        .unwrap();
    assert!(made.success());
    let server = json!({
        "runner": "docker", "package": format!("example/server@sha256:{digest}"),
        "version": "1.0", "args": ["normal"],
    });
    world.approve(CONNECTION, &server);
    let mut body = call_body(CONNECTION, server, "hello");
    body["project"]["id"] = json!(P1);
    (world, body, gate)
}

fn pulling(world: &World) -> impl Fn() -> bool {
    let log = world.dir.path().join("docker.log");
    move || std::fs::read_to_string(&log).is_ok_and(|l| l.contains("pull "))
}

/// Lets a pull still waiting go, from a thread nothing joins: with no reader left, the open
/// would wait for ever.
fn release(gate: PathBuf) {
    std::thread::spawn(move || {
        let _ = std::fs::write(gate, b"go\n");
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn a_project_kill_stops_its_runner_command_and_not_another_projects() {
    let (world, body, gate) = pulling_world();
    let ctx = Ctx {
        scope: &world.scope,
        cancel: Cancel::never(),
    };
    let call = world
        .mcp
        .handle(&ctx, "mcp.call", body.as_object().unwrap().clone());
    let kills = async {
        assert!(until(Duration::from_secs(10), pulling(&world)).await);
        let other = Shutdown::Kill(KillScope::Project(P2.into()));
        let other = world.mcp.shutdown(&other).await;
        let ours = Shutdown::Kill(KillScope::Project(P1.into()));
        let ours = world.mcp.shutdown(&ours).await;
        release(gate);
        (other, ours)
    };
    let (called, (other, ours)) = tokio::join!(call, kills);
    assert_eq!((other.stopped, other.survivors), (0, 0));
    assert!(ours.stopped >= 1 && ours.survivors == 0, "{ours:?}");
    assert!(called.is_err(), "{called:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_command_the_kills_cancel_stopped_first_is_counted_by_the_kill() {
    let (world, body, gate) = pulling_world();
    let (source, cancel) = Cancel::pair();
    let ctx = Ctx {
        scope: &world.scope,
        cancel,
    };
    let call = world
        .mcp
        .handle(&ctx, "mcp.call", body.as_object().unwrap().clone());
    let fire = async {
        assert!(until(Duration::from_secs(10), pulling(&world)).await);
        source.cancel();
    };
    let (called, ()) = tokio::join!(call, fire);
    release(gate);
    assert!(called.is_err(), "{called:?}");
    let kill = Shutdown::Kill(KillScope::Runs(vec!["none".into()]));
    assert_eq!(world.mcp.shutdown(&kill).await.stopped, 0);
    let kill = Shutdown::Kill(KillScope::Project(P1.into()));
    let counted = world.mcp.shutdown(&kill).await;
    assert!(
        counted.stopped >= 1 && counted.survivors == 0,
        "{counted:?}"
    );
    // Counted once.
    assert_eq!(world.mcp.shutdown(&kill).await.stopped, 0);
}
