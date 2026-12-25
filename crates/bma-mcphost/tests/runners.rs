//! The `uvx` and `docker` runners against scripted fakes: hashes required and narrowed to the
//! pin, no build backends by default, an image only by digest, secrets passed by name only.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Servers are counted and cleaned up through `/proc` (tests/support/procs.rs), and bma-proc's
// supervision is proven on Linux only (no /proc on macOS, no spawner on Windows yet).
#![cfg(target_os = "linux")]

mod support;

use std::path::PathBuf;

use bma_types::{Code, ConnectionId};
use bma_vault::Injection;
use serde_json::json;
use support::*;

fn uv_world() -> (World, PathBuf, PathBuf, String) {
    uv_world_with("ab", "cd")
}

/// The package has a wheel with this hash, and a source archive with the other.
fn uv_world_with(wheel: &str, source: &str) -> (World, PathBuf, PathBuf, String) {
    let world = World::new();
    let log = world.dir.path().join("uv.log");
    let lock_copy = world.dir.path().join("lock-copy.txt");
    let (hash, other) = (wheel.repeat(32), source.repeat(32));
    let uv = support::fake::UV
        .replace("@LOG@", log.to_str().unwrap())
        .replace("@SERVER@", world.server.to_str().unwrap())
        .replace("@LOCKCOPY@", lock_copy.to_str().unwrap())
        .replace("@HASH@", &hash)
        .replace("@OTHER@", &other);
    support::fake::script(&world.fakebin.join("uv"), &uv);
    (world, log, lock_copy, format!("sha256:{hash}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn uv_installs_with_required_hashes_narrowed_to_the_pin_and_no_builds() {
    let (mut world, log, lock_copy, integrity) = uv_world();
    let resolved = world
        .send(
            "mcp.resolve",
            resolve_body("uvx", "example-server==1.0.0", None),
        )
        .await
        .unwrap();
    assert_eq!(resolved["integrities"].as_array().unwrap().len(), 2);
    let server = json!({ "runner": "uvx", "package": "example-server", "version": "1.0.0", "integrity": integrity, "args": ["normal"] });
    let answer = world
        .send("mcp.call", call_body(CONNECTION, server, "hello"))
        .await
        .unwrap();
    assert!(text_of(&answer).starts_with("hello from"));
    let calls = std::fs::read_to_string(&log).unwrap();
    let install = calls
        .lines()
        .find(|l| l.starts_with("pip install"))
        .unwrap();
    assert!(
        install.contains("--require-hashes") && install.contains("--only-binary :all:"),
        "{install}"
    );
    let lock = std::fs::read_to_string(&lock_copy).unwrap();
    assert!(
        lock.contains(&format!("example-server==1.0.0 --hash={integrity}")),
        "{lock}"
    );
    assert_eq!(
        lock.matches("--hash=").count(),
        2,
        "the package's other file is gone; its dependency stays: {lock}"
    );
}

/// A pin of the source archive could not be installed without its build, whichever hash is first.
#[tokio::test(flavor = "multi_thread")]
async fn what_uv_resolves_to_is_a_wheel_and_never_the_source_archive() {
    for (wheel, source) in [("ab", "cd"), ("cd", "ab")] {
        let (mut world, log, _, integrity) = uv_world_with(wheel, source);
        let body = resolve_body("uvx", "example-server==1.0.0", None);
        let resolved = world.send("mcp.resolve", body).await.unwrap();
        assert_eq!(resolved["integrity"], integrity.as_str());
        assert_eq!(resolved["integrities"].as_array().unwrap().len(), 2);
        // Without the flag one of them would run a package's code, for a person who only looks.
        let calls = std::fs::read_to_string(&log).unwrap();
        let compiles: Vec<&str> = calls.lines().collect();
        assert_eq!(compiles.len(), 2, "{calls}");
        for call in compiles {
            let words: Vec<&str> = call.split(' ').collect();
            assert!(words.starts_with(&["pip", "compile"]), "{call}");
            assert!(words.contains(&"--no-build"), "{call}");
        }
    }
}

/// The one to pin comes from the second lock and has to stand in the first: that is the one whose
/// digest the person approves.
#[tokio::test(flavor = "multi_thread")]
async fn a_wheel_the_lock_does_not_list_is_not_pinned() {
    let (mut world, _, _, integrity) = uv_world();
    let listed = integrity.strip_prefix("sha256:").unwrap();
    let uv = world.fakebin.join("uv");
    let script = std::fs::read_to_string(&uv).unwrap();
    // The first one it writes is that of `pylock.toml`.
    support::fake::script(&uv, &script.replacen(listed, &"ef".repeat(32), 1));
    let body = resolve_body("uvx", "example-server==1.0.0", None);
    let refused = world.send("mcp.resolve", body).await.unwrap_err();
    assert_eq!(refused.code, Code::HelperUnsupported);
    assert_eq!(refused.cause.as_deref(), Some("uv_wheel"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_package_without_a_wheel_for_this_machine_says_so() {
    // As uv 0.14 says it: of one version, of a range, broken into lines, and of another system.
    let no_wheels = "Because example-server==1.0.0 has no usable wheels and you require it";
    let of_a_range = "Because all versions of helper-lib have no usable wheels and you require it";
    let broken = "Because helper-lib==2.0.0 has no usable\n         wheels and only";
    let other_system = "Because example-server==1.0.0 has no wheels with a matching platform tag";
    let of_all = "Because all versions of helper-lib have no wheels with a matching Python ABI tag";
    let no_version = "Because there is no version of example-server==1.0.0";
    for (says, cause) in [
        (no_wheels, "no_wheel"),
        (of_a_range, "no_wheel"),
        (broken, "no_wheel"),
        (other_system, "no_wheel"),
        (of_all, "no_wheel"),
        (no_version, "uv_compile"),
    ] {
        let (mut world, _, _, _) = uv_world();
        let uv = format!("#!/bin/sh\necho 'error: {says}' >&2\nexit 1\n");
        support::fake::script(&world.fakebin.join("uv"), &uv);
        let body = resolve_body("uvx", "example-server==1.0.0", None);
        let refused = world.send("mcp.resolve", body).await.unwrap_err();
        assert_eq!(refused.code, Code::HelperUnsupported);
        assert_eq!(refused.cause.as_deref(), Some(cause), "{says}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_uv_hash_the_index_does_not_list_is_refused() {
    let (mut world, _, _, _) = uv_world();
    let server = json!({ "runner": "uvx", "package": "example-server", "version": "1.0.0", "integrity": format!("sha256:{}", "ef".repeat(32)) });
    let refused = world
        .send("mcp.list", list_body(CONNECTION, server))
        .await
        .unwrap_err();
    assert_eq!(
        (refused.code, refused.cause.as_deref()),
        (Code::HelperMcpUnpinned, Some("integrity_changed"))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn docker_runs_the_digest_with_secrets_by_name_and_removes_the_container() {
    let mut world = World::new();
    let log = world.dir.path().join("docker.log");
    let digest = "ab".repeat(32);
    let docker = support::fake::DOCKER
        .replace("@LOG@", log.to_str().unwrap())
        .replace("@SERVER@", world.server.to_str().unwrap())
        .replace("@DIGEST@", &digest);
    support::fake::script(&world.fakebin.join("docker"), &docker);
    let resolved = world
        .send(
            "mcp.resolve",
            resolve_body("docker", "example/server", Some("1.0")),
        )
        .await
        .unwrap();
    assert_eq!(resolved["integrity"], json!(format!("sha256:{digest}")));
    let secret = canary();
    let connection: ConnectionId = CONNECTION.parse().unwrap();
    let marker = bma_exec::stdio_env::marker(connection);
    let items = vec![sealed(
        item_id(1),
        secret.as_bytes(),
        &[&marker],
        Injection::Env {
            name: "API_TOKEN".into(),
        },
    )];
    let server = json!({
        "runner": "docker", "package": format!("example/server@sha256:{digest}"), "version": "1.0",
        "args": ["normal"],
        "env": [{ "name": "API_TOKEN", "reference": "bma://token", "item": item_id(1).to_string() }],
    });
    let mut body = call_body(CONNECTION, server, "hello");
    body["items"] = json!(items);
    world.send("mcp.call", body).await.unwrap();
    world.send("mcp.stop", json!({})).await.unwrap();
    let calls = std::fs::read_to_string(&log).unwrap();
    assert!(!calls.contains(&secret), "no secret value on a docker argv");
    let run = calls.lines().find(|l| l.starts_with("run ")).unwrap();
    assert!(
        run.contains("--pull=never")
            && run.contains("-e API_TOKEN ")
            && run.contains(&format!("example/server@sha256:{digest} normal")),
        "{run}"
    );
    assert!(calls.contains(&format!("pull --quiet example/server@sha256:{digest}")));
    assert!(
        calls.lines().any(|l| l.starts_with("rm -f bma-mcp-")),
        "{calls}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_probe_reports_runners_found_and_their_versions() {
    use bma_capability::Capability;
    let world = World::new();
    assert!(world.mcp.probe().mcp_runners.is_empty());
    support::fake::script(
        &world.fakebin.join("uv"),
        "#!/bin/sh\necho 'uv 0.4.18 (abc 2024-01-01)'\n",
    );
    support::fake::script(
        &world.fakebin.join("docker"),
        "#!/bin/sh\necho 'Docker version 27.1.1, build x'\n",
    );
    assert_eq!(
        world.mcp.detect_runners().await,
        ["uv 0.4.18", "docker 27.1.1"]
    );
    assert_eq!(
        world.mcp.probe().mcp_runners,
        ["uv 0.4.18", "docker 27.1.1"]
    );
    assert_eq!(world.mcp.probe().mcp_active, 0);
}
