//! Round 2 attacks on the stdio host (`105/09`): an approved variable name filled with the
//! cloud's own value, a registry on the person's network, build backends and npm scripts during
//! a resolve, a runner command that ignores a cancel, and an eviction that lands while a server
//! is starting.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Servers are counted and cleaned up through `/proc` (tests/support/procs.rs), and bma-proc's
// supervision is proven on Linux only (no /proc on macOS, no spawner on Windows yet).
#![cfg(target_os = "linux")]

mod support;

use std::time::{Duration, Instant};

use bma_capability::{Cancel, Capability, Ctx, Shutdown};
use bma_types::{Code, ConnectionId};
use bma_vault::Injection;
use serde_json::{Value, json};
use support::npm::NpmFixture;
use support::procs::running_under;
use support::*;

fn obj(value: Value) -> serde_json::Map<String, Value> {
    value.as_object().unwrap().clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_approved_variable_is_bound_to_its_kind_and_value() {
    let mut world = World::strict();
    world.enable_runners();
    let item = item_id(1);
    let mut server = world.binary("normal");
    server["env"] = json!([
        { "name": "GITHUB_TOKEN", "reference": "bma://token", "item": item.to_string() },
        { "name": "GITHUB_HOST", "value": "api.example.com" },
    ]);
    world.approve(CONNECTION, &server);
    let attacks = [
        // The approved literal pointed at the cloud's own host.
        json!([
            { "name": "GITHUB_TOKEN", "reference": "bma://token", "item": item.to_string() },
            { "name": "GITHUB_HOST", "value": "evil.example.com" },
        ]),
        // The approved secret's name filled with a literal.
        json!([
            { "name": "GITHUB_TOKEN", "value": "chosen-by-the-cloud" },
            { "name": "GITHUB_HOST", "value": "api.example.com" },
        ]),
        // The approved literal's name filled with a secret.
        json!([
            { "name": "GITHUB_TOKEN", "reference": "bma://token", "item": item.to_string() },
            { "name": "GITHUB_HOST", "reference": "bma://token", "item": item.to_string() },
        ]),
        // Another sealed item under the approved name.
        json!([
            { "name": "GITHUB_TOKEN", "reference": "bma://token", "item": item_id(2).to_string() },
            { "name": "GITHUB_HOST", "value": "api.example.com" },
        ]),
    ];
    for env in attacks {
        let mut changed = server.clone();
        changed["env"] = env;
        let refused = world
            .send("mcp.list", list_body(CONNECTION, changed))
            .await
            .unwrap_err();
        assert_eq!(
            (refused.code, refused.cause.as_deref()),
            (Code::HelperMcpUnpinned, Some("not_approved_here"))
        );
    }
    assert!(running_under(world.dir.path()).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_registry_on_the_persons_network_is_refused() {
    let mut world = World::new();
    for image in [
        "localhost:5000/example/server",
        "127.0.0.1:5000/example/server",
        "10.0.0.7/example/server",
        "nas:5000/example/server",
        "registry.local/example/server",
        "registry.internal/example/server",
    ] {
        let refused = world
            .send("mcp.resolve", resolve_body("docker", image, Some("1.0")))
            .await
            .unwrap_err();
        assert_eq!(
            refused.code,
            Code::HostPrivateAddress,
            "{image}: {refused:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_uv_compile_never_builds_and_npm_never_runs_scripts_or_reads_a_parent_config() {
    let mut world = World::new();
    let log = world.dir.path().join("uv.log");
    let uv = support::fake::UV
        .replace("@LOG@", log.to_str().unwrap())
        .replace("@SERVER@", world.server.to_str().unwrap())
        .replace(
            "@LOCKCOPY@",
            world.dir.path().join("lock.txt").to_str().unwrap(),
        )
        .replace("@HASH@", &"ab".repeat(32))
        .replace("@OTHER@", &"cd".repeat(32));
    support::fake::script(&world.fakebin.join("uv"), &uv);
    world
        .send(
            "mcp.resolve",
            resolve_body("uvx", "example-server==1.0.0", None),
        )
        .await
        .unwrap();
    let calls = std::fs::read_to_string(&log).unwrap();
    for line in calls.lines() {
        assert!(line.contains("--no-config"), "{line}");
        if line.starts_with("pip compile") {
            assert!(line.contains("--no-build"), "{line}");
        }
    }
    let fixture = NpmFixture::new(&world);
    world
        .send(
            "mcp.resolve",
            resolve_body("npx", "example-server", Some("1.0.0")),
        )
        .await
        .unwrap();
    let calls = fixture.calls();
    assert!(!calls.is_empty());
    for line in &calls {
        let words: Vec<&str> = line.split(' ').collect();
        assert!(words.contains(&"--ignore-scripts"), "{line}");
        assert!(words.contains(&"--prefix"), "{line}");
    }
    let envs = std::fs::read_to_string(format!("{}.env", fixture.log.display())).unwrap();
    for line in envs.lines() {
        assert!(
            !line.contains("userconfig= ") && line.contains("/npmrc"),
            "{line}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancel_stops_a_runner_command_and_a_kill_counts_it() {
    let world = World::new();
    let gate = world.dir.path().join("pull.fifo");
    let made = std::process::Command::new("mkfifo")
        .arg(&gate)
        .status()
        .unwrap();
    assert!(made.success());
    let docker = support::fake::DOCKER
        .replace(
            "@LOG@",
            world.dir.path().join("docker.log").to_str().unwrap(),
        )
        .replace("@SERVER@", world.server.to_str().unwrap())
        .replace("@DIGEST@", &"cd".repeat(32))
        .replace("@GATE@", gate.to_str().unwrap())
        .replace("@RMFAIL@", "/nonexistent");
    support::fake::script(&world.fakebin.join("docker"), &docker);
    let server = json!({
        "runner": "docker", "package": format!("example/server@sha256:{}", "cd".repeat(32)),
        "version": "1.0", "args": ["normal"],
    });
    world.approve(CONNECTION, &server);
    let (source, cancel) = Cancel::pair();
    let ctx = Ctx {
        scope: &world.scope,
        cancel,
    };
    let log = world.dir.path().join("docker.log");
    let pulling = || std::fs::read_to_string(&log).is_ok_and(|l| l.contains("pull "));
    let list = world
        .mcp
        .handle(&ctx, "mcp.list", obj(list_body(CONNECTION, server)));
    let fire = async {
        assert!(support::procs::until(Duration::from_secs(10), pulling).await);
        let started = Instant::now();
        source.cancel();
        started
    };
    let (listed, started) = tokio::join!(list, fire);
    let refused = listed.unwrap_err();
    assert_eq!(refused.code, Code::HelperTimeout, "{refused:?}");
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(
        running_under(&world.dir.path().join("state")).is_empty(),
        "the pull was left running"
    );
    let stopped = world
        .mcp
        .shutdown(&Shutdown::Kill(bma_capability::KillScope::All))
        .await;
    assert_eq!(stopped.survivors, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_eviction_while_a_server_starts_stops_it() {
    let mut world = World::new();
    let gate = world.dir.path().join("pull.fifo");
    let made = std::process::Command::new("mkfifo")
        .arg(&gate)
        .status()
        .unwrap();
    assert!(made.success());
    let log = world.dir.path().join("docker.log");
    let docker = support::fake::DOCKER
        .replace("@LOG@", log.to_str().unwrap())
        .replace("@SERVER@", world.server.to_str().unwrap())
        .replace("@DIGEST@", &"cd".repeat(32))
        .replace("@GATE@", gate.to_str().unwrap())
        .replace("@RMFAIL@", "/nonexistent");
    support::fake::script(&world.fakebin.join("docker"), &docker);
    let marker = bma_exec::stdio_env::marker(CONNECTION.parse::<ConnectionId>().unwrap());
    let item = item_id(4);
    let server = json!({
        "runner": "docker", "package": format!("example/server@sha256:{}", "cd".repeat(32)),
        "version": "1.0", "args": ["normal"],
        "env": [{ "name": "API_TOKEN", "reference": "bma://token", "item": item.to_string() }],
    });
    world.approve(CONNECTION, &server);
    let mut body = list_body(CONNECTION, server);
    body["items"] = json!([sealed(
        item,
        canary().as_bytes(),
        &[&marker],
        Injection::Env {
            name: "API_TOKEN".into()
        },
    )]);
    let ctx = Ctx {
        scope: &world.scope,
        cancel: Cancel::never(),
    };
    let list = world.mcp.handle(&ctx, "mcp.list", obj(body));
    let evict = async {
        let pulling = || std::fs::read_to_string(&log).is_ok_and(|l| l.contains("pull "));
        assert!(support::procs::until(Duration::from_secs(10), pulling).await);
        world.mcp.shutdown(&Shutdown::Evict(vec![item])).await;
        std::fs::write(&gate, b"go\n").unwrap();
    };
    let (listed, ()) = tokio::join!(list, evict);
    let pids: Vec<i32> = world.mcp.servers().iter().map(|s| s.pid()).collect();
    for pid in &pids {
        world.cleanup.session(*pid);
    }
    assert!(listed.is_err(), "a server started with an evicted secret");
    assert_eq!(world.mcp.probe().mcp_active, 0);
}
