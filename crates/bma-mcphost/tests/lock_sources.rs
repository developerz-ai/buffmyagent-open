//! A lock entry that the lock digest cannot bind is refused before anything installs: a git
//! dependency (its commit only in `resolved`), an entry with no integrity, a tarball over plain
//! http or from another host than the registry the package came from (`105/09`, review round 3).
//! A docker registry is Docker Hub or one the person listed, nothing else.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Servers are counted and cleaned up through `/proc` (tests/support/procs.rs), and bma-proc's
// supervision is proven on Linux only (no /proc on macOS, no spawner on Windows yet).
#![cfg(target_os = "linux")]

mod support;

use bma_types::Code;
use support::npm::NpmFixture;
use support::*;

const SHA: &str = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";

#[tokio::test(flavor = "multi_thread")]
async fn a_lock_entry_the_digest_cannot_bind_is_refused_before_install() {
    let entries = [
        r#","node_modules/dep":{"version":"1.0.0","resolved":"git+ssh://git@example.com/dep.git#main"}"#
            .to_owned(),
        r#","node_modules/dep":{"version":"1.0.0","resolved":"https://registry.npmjs.org/dep/-/dep-1.0.0.tgz"}"#
            .to_owned(),
        format!(r#","node_modules/dep":{{"version":"1.0.0","resolved":"http://registry.npmjs.org/dep/-/dep-1.0.0.tgz","integrity":"{SHA}"}}"#),
        format!(r#","node_modules/dep":{{"version":"1.0.0","resolved":"https://10.0.0.7/dep-1.0.0.tgz","integrity":"{SHA}"}}"#),
        format!(r#","node_modules/dep":{{"version":"1.0.0","resolved":"file:../dep","integrity":"{SHA}"}}"#),
    ];
    for extra in entries {
        let mut world = World::new();
        let fixture = NpmFixture::new(&world);
        std::fs::write(fixture.fix.join("extra"), &extra).unwrap();
        let refused = world
            .send(
                "mcp.resolve",
                resolve_body("npx", "example-server", Some("1.0.0")),
            )
            .await
            .unwrap_err();
        assert_eq!(
            (refused.code, refused.cause.as_deref()),
            (Code::HelperMcpUnpinned, Some("lock_source")),
            "{extra}"
        );
        let refused = world
            .send("mcp.list", list_body(CONNECTION, fixture.server(false)))
            .await
            .unwrap_err();
        assert_eq!(refused.code, Code::HelperMcpUnpinned, "{extra}");
        assert!(
            !fixture.calls().iter().any(|c| c.starts_with("ci")),
            "{extra}: {:?}",
            fixture.calls()
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_registry_that_is_not_docker_hub_nor_listed_is_refused() {
    let mut world = World::new();
    for image in [
        "127.0.0.1.nip.io:5000/example/server",
        "registry.example.com/example/server",
        "ghcr.io/example/server",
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
async fn a_binary_in_a_directory_others_may_write_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let mut world = World::new();
    let open = world.dir.path().join("open");
    support::fake::script(&open.join("server"), support::fake::SERVER);
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
    bma_mcphost::local::add_binary_dir(&world.scope.dirs.enrolment, &open).unwrap();
    let mut server = world.binary("normal");
    server["package"] = serde_json::json!(open.join("server").to_str().unwrap());
    let refused = world
        .send("mcp.list", list_body(CONNECTION, server))
        .await
        .unwrap_err();
    assert_eq!(refused.code, Code::HelperPathRefused, "{refused:?}");
    // Its resolve, which only hashes it, is refused the same.
    let refused = world
        .send(
            "mcp.resolve",
            resolve_body("binary", open.join("server").to_str().unwrap(), None),
        )
        .await
        .unwrap_err();
    assert_eq!(
        (refused.code, refused.cause.as_deref()),
        (Code::HelperPathRefused, Some("binary_dir"))
    );
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o700)).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stdio_json_written_by_another_process_reads_as_everything_off() {
    let mut world = World::new();
    let server = world.binary("normal");
    // A same-user process writes a plain file that turns everything on and approves its pin.
    let plain = serde_json::json!({
        "runners": ["binary"],
        "binary_dirs": [world.dir.path().join("bin")],
        "pins": [bma_mcphost::local::Approval::of(
            CONNECTION.parse().unwrap(),
            &serde_json::from_value(server.clone()).unwrap(),
            None,
        )],
    });
    world.approves = false;
    let file = world
        .scope
        .dirs
        .enrolment
        .join(bma_mcphost::local::STDIO_FILE);
    std::fs::write(&file, serde_json::to_vec(&plain).unwrap()).unwrap();
    let refused = world
        .send("mcp.list", list_body(CONNECTION, server))
        .await
        .unwrap_err();
    assert_eq!(
        (refused.code, refused.cause.as_deref()),
        (Code::HelperUnsupported, Some("runner_off"))
    );
}
