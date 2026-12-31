//! Stops that report what is true: a second stop waits for the first and escalates, a project or
//! run kill stops only the servers that served it, a container `docker rm -f` did not confirm
//! gone is a survivor and keeps its pool place, and a stop during a start leaves no orphan.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Servers are counted and cleaned up through `/proc` (tests/support/procs.rs), and bma-proc's
// supervision is proven on Linux only (no /proc on macOS, no spawner on Windows yet).
#![cfg(target_os = "linux")]

mod support;

use std::path::PathBuf;
use std::time::Duration;

use bma_capability::{Cancel, Capability, Ctx, KillScope, Shutdown};
use bma_types::Code;
use serde_json::{Value, json};
use support::procs::{in_session, running_under, until};
use support::*;

const P1: &str = "0192f0c0-2222-7000-8000-0000000000a1";
const P2: &str = "0192f0c0-2222-7000-8000-0000000000a2";
const RUN: &str = "0192f0c0-8888-7000-8000-0000000000b1";

fn connection(n: usize) -> String {
    format!("0192f0c0-5555-7000-8000-{n:012x}")
}

fn obj(value: Value) -> serde_json::Map<String, Value> {
    value.as_object().unwrap().clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_stop_waits_for_the_first_and_both_report_none_left() {
    let mut world = World::new();
    world
        .send("mcp.list", list_body(CONNECTION, world.binary("stubborn")))
        .await
        .unwrap();
    let pid = world.mcp.servers()[0].pid();
    let ctx = Ctx {
        scope: &world.scope,
        cancel: Cancel::never(),
    };
    let stop = || world.mcp.handle(&ctx, "mcp.stop", obj(json!({})));
    let (one, two) = tokio::join!(stop(), stop());
    for answer in [one.unwrap(), two.unwrap()] {
        assert_eq!(answer["survivors"], 0, "{answer:?}");
    }
    assert!(in_session(pid).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_project_or_run_kill_stops_only_the_servers_that_served_it() {
    let mut world = World::new();
    let server = world.binary("normal");
    let mut first = call_body(&connection(1), server.clone(), "hello");
    first["project"]["id"] = json!(P1);
    let mut second = call_body(&connection(2), server.clone(), "hello");
    second["project"]["id"] = json!(P2);
    let mut third = call_body(&connection(3), server.clone(), "hello");
    third["project"]["id"] = json!(P2);
    third["actor"]["run"] = json!(RUN);
    for body in [first, second, third] {
        world.send("mcp.call", body).await.unwrap();
    }
    let pids: Vec<i32> = world.mcp.servers().iter().map(|s| s.pid()).collect();
    let alive = |pids: &[i32]| {
        pids.iter()
            .map(|p| !in_session(*p).is_empty())
            .collect::<Vec<_>>()
    };
    let stopped = world
        .mcp
        .shutdown(&Shutdown::Kill(KillScope::Runs(vec![RUN.into()])))
        .await;
    assert_eq!((stopped.stopped >= 1, stopped.survivors), (true, 0));
    assert_eq!(alive(&pids), [true, true, false]);
    let stopped = world
        .mcp
        .shutdown(&Shutdown::Kill(KillScope::Project(P1.into())))
        .await;
    assert_eq!((stopped.stopped >= 1, stopped.survivors), (true, 0));
    assert_eq!(alive(&pids), [false, true, false]);
}

/// A world whose `docker` waits on a FIFO at `pull` and fails `rm` while a file exists.
fn docker_world(limits: bma_mcphost::PoolLimits) -> (World, Value, PathBuf, PathBuf) {
    let world = World::with(limits, |_| {});
    let digest = "cd".repeat(32);
    let gate = world.dir.path().join("pull.fifo");
    let rmfail = world.dir.path().join("rm.fail");
    let docker = support::fake::DOCKER
        .replace(
            "@LOG@",
            world.dir.path().join("docker.log").to_str().unwrap(),
        )
        .replace("@SERVER@", world.server.to_str().unwrap())
        .replace("@DIGEST@", &digest)
        .replace("@GATE@", gate.to_str().unwrap())
        .replace("@RMFAIL@", rmfail.to_str().unwrap());
    support::fake::script(&world.fakebin.join("docker"), &docker);
    let server = json!({
        "runner": "docker", "package": format!("example/server@sha256:{digest}"),
        "version": "1.0", "args": ["normal"],
    });
    (world, server, gate, rmfail)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_container_not_confirmed_gone_is_a_survivor_and_keeps_its_place() {
    let limits = bma_mcphost::PoolLimits {
        max_servers: 1,
        ..test_limits()
    };
    let (mut world, server, _, rmfail) = docker_world(limits);
    world
        .send("mcp.list", list_body(&connection(1), server.clone()))
        .await
        .unwrap();
    std::fs::write(&rmfail, b"").unwrap();
    let answer = world.send("mcp.stop", json!({})).await.unwrap();
    assert_eq!(answer["survivors"], 1, "{answer:?}");
    // The place stays taken while the container may run.
    let busy = world
        .send("mcp.list", list_body(&connection(2), server.clone()))
        .await
        .unwrap_err();
    assert_eq!(
        (busy.code, busy.cause.as_deref()),
        (Code::HelperBusy, Some("full"))
    );
    // Once `docker rm -f` confirms it, the next stop says so and frees the place.
    std::fs::remove_file(&rmfail).unwrap();
    let answer = world.send("mcp.stop", json!({})).await.unwrap();
    assert_eq!(answer["survivors"], 0, "{answer:?}");
    world
        .send("mcp.list", list_body(&connection(2), server))
        .await
        .unwrap();
}

/// The person takes something back, or a start fails, and what was stopped is not gone at the first
/// try: nobody has to stop it again.
#[tokio::test(flavor = "multi_thread")]
async fn what_survives_a_stop_is_tried_again_until_it_is_gone() {
    for starts in [true, false] {
        let limits = bma_mcphost::PoolLimits {
            max_servers: 1,
            start_timeout: Duration::from_secs(1),
            ..test_limits()
        };
        let (mut world, server, _, rmfail) = docker_world(limits);
        let (first, second) = (connection(1), connection(2));
        let mut asked = server.clone();
        if !starts {
            asked["args"] = json!(["never"]);
            std::fs::write(&rmfail, b"").unwrap();
        }
        let started = world.send("mcp.list", list_body(&first, asked)).await;
        assert_eq!(started.is_ok(), starts, "{started:?}");
        if starts {
            std::fs::write(&rmfail, b"").unwrap();
            support::kept::Person::of(&world).chooses(&first, bma_sandbox::Mode::Fs);
        }
        let log = world.dir.path().join("docker.log");
        let tried = || {
            let log = std::fs::read_to_string(&log).unwrap_or_default();
            log.lines().filter(|line| line.starts_with("rm ")).count()
        };
        assert!(until(Duration::from_secs(10), || tried() == 1).await);
        // Not again and again without a pause: that is for the clock to say. Its place stays taken.
        assert!(!until(Duration::from_secs(3), || tried() > 1).await);
        let full = world.send("mcp.list", list_body(&second, server.clone()));
        assert_eq!(full.await.unwrap_err().cause.as_deref(), Some("full"));
        std::fs::remove_file(&rmfail).unwrap();
        world.clock.advance(Duration::from_secs(30));
        assert!(until(Duration::from_secs(10), || tried() == 2).await);
        // The place is free once that is done, and it is not tried any more.
        let mut place = Err(());
        for _ in 0..100 {
            let list = world.send("mcp.list", list_body(&second, server.clone()));
            place = list.await.map(|_| ()).map_err(|_| ());
            if place.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(place, Ok(()));
        world.clock.advance(Duration::from_secs(30));
        assert!(!until(Duration::from_secs(3), || tried() > 2).await);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stop_during_a_start_leaves_no_orphan() {
    let (mut world, server, gate, _) = docker_world(test_limits());
    let made = std::process::Command::new("mkfifo")
        .arg(&gate)
        .status()
        .unwrap();
    assert!(made.success());
    let log = world.dir.path().join("docker.log");
    let ctx = Ctx {
        scope: &world.scope,
        cancel: Cancel::never(),
    };
    world.approve(CONNECTION, &server);
    let start = world
        .mcp
        .handle(&ctx, "mcp.list", obj(list_body(CONNECTION, server)));
    let stop = async {
        let pulling = || std::fs::read_to_string(&log).is_ok_and(|l| l.contains("pull "));
        assert!(until(Duration::from_secs(10), pulling).await);
        let stopped = world
            .mcp
            .handle(&ctx, "mcp.stop", obj(json!({ "connection": CONNECTION })))
            .await;
        std::fs::write(&gate, b"go\n").unwrap();
        stopped
    };
    let (started, stopped) = tokio::join!(start, stop);
    stopped.unwrap();
    let pids: Vec<i32> = world.mcp.servers().iter().map(|s| s.pid()).collect();
    for pid in &pids {
        world.cleanup.session(*pid);
    }
    let refused = started.unwrap_err();
    assert_eq!(refused.code, Code::HelperTimeout, "{refused:?}");
    assert_eq!(world.mcp.probe().mcp_active, 0, "an orphan server runs");
    assert!(pids.iter().all(|pid| in_session(*pid).is_empty()));
    assert!(running_under(&world.dir.path().join("state")).is_empty());
}
