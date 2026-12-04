//! Pins: an exact version and its integrity, or `X_HELPER_MCP_UNPINNED` before anything runs.
//! The same version with another integrity is refused, and a pinned file that changed after it
//! was pinned is refused at its next start.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Servers are counted and cleaned up through `/proc` (tests/support/procs.rs), and bma-proc's
// supervision is proven on Linux only (no /proc on macOS, no spawner on Windows yet).
#![cfg(target_os = "linux")]

mod support;

use bma_mcphost::pin::{Pin, Runner};
use bma_types::Code;
use serde_json::{Value, json};
use support::npm::NpmFixture;
use support::*;

const SHA512: &str = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";

fn sha256() -> String {
    format!("sha256:{}", "ab".repeat(32))
}

fn code_of(runner: Runner, package: &str, version: &str, integrity: &str) -> Option<Code> {
    Pin::parse(runner, package, version, integrity, &[], false)
        .err()
        .map(|r| r.code)
}

#[test]
fn ranges_tags_latest_git_and_urls_are_unpinned() {
    let unpinned = Some(Code::HelperMcpUnpinned);
    for version in [
        "^1.2.0", "~1.2.0", "latest", "next", "1.x", ">=1.0.0", "1.2", "v1.2.3", "1.2.3 ", "*", "",
        "01.2.3", "-1.2.3",
    ] {
        assert_eq!(
            code_of(Runner::Npx, "example-server", version, SHA512),
            unpinned,
            "{version:?}"
        );
    }
    for package in [
        "git+https://example.com/x.git",
        "github:example/server",
        "example/server",
        "https://example.com/x.tgz",
        "file:../x",
        "--registry=https://example.com",
        "-e",
        "example server",
        "Example-Server",
        "example-server@1.2.3",
        "@scope",
        "",
    ] {
        assert_eq!(
            code_of(Runner::Npx, package, "1.2.3", SHA512),
            unpinned,
            "{package:?}"
        );
    }
    for integrity in ["", "sha1-AAAA", "sha512-short", &sha256()] {
        assert_eq!(
            code_of(Runner::Npx, "example-server", "1.2.3", integrity),
            unpinned,
            "{integrity}"
        );
    }
    assert_eq!(
        code_of(
            Runner::Npx,
            "@scope/example-server",
            "1.2.3-rc.1+b.5",
            SHA512
        ),
        None
    );
    // uvx: name==version and a sha256; never unhashed or a range.
    for (package, version) in [
        ("example-server>=1.0", ""),
        ("example-server", "~=1.0"),
        ("example-server", "1.*"),
        ("example-server", "1.0,<2"),
        ("-r", "1.0"),
    ] {
        assert_eq!(
            code_of(Runner::Uvx, package, version, &sha256()),
            unpinned,
            "{package} {version}"
        );
    }
    assert_eq!(code_of(Runner::Uvx, "example-server", "1.0", ""), unpinned);
    assert_eq!(
        code_of(Runner::Uvx, "example-server==1.0.2", "", &sha256()),
        None
    );
    assert_eq!(
        code_of(Runner::Uvx, "example_server", "1.0rc1", &sha256()),
        None
    );
}

#[test]
fn a_docker_tag_or_an_image_with_extra_arguments_is_unpinned() {
    let digest = "ab".repeat(32);
    let unpinned = Some(Code::HelperMcpUnpinned);
    for package in [
        "example/server:latest".to_owned(),
        "example/server:1.0".to_owned(),
        format!("example/server@sha256:{digest} --privileged"),
        format!("--privileged example/server@sha256:{digest}"),
        format!("example/server@sha256:{digest};rm"),
        "-v /:/host example/server".to_owned(),
        "Example/Server".to_owned(),
    ] {
        assert_eq!(
            code_of(Runner::Docker, &package, "1", ""),
            unpinned,
            "{package}"
        );
    }
    let by_digest = format!("example/server@sha256:{digest}");
    assert_eq!(code_of(Runner::Docker, &by_digest, "1", ""), None);
    assert_eq!(
        code_of(
            Runner::Docker,
            "registry.example.com:5000/team/server",
            "1",
            &sha256()
        ),
        None
    );
    // A digest in the package and another in the integrity disagree.
    assert_eq!(
        code_of(
            Runner::Docker,
            &by_digest,
            "1",
            &format!("sha256:{}", "cd".repeat(32))
        ),
        unpinned
    );
}

#[test]
fn a_relative_binary_path_is_refused_and_arguments_are_bounded() {
    for path in [
        "bin/server",
        "./server",
        "/opt/../bin/sh",
        "/opt/./server",
        "server",
    ] {
        assert_eq!(
            code_of(Runner::Binary, path, "", &sha256()),
            Some(Code::HelperPathRefused),
            "{path}"
        );
    }
    let many: Vec<String> = (0..65).map(|n| n.to_string()).collect();
    let refused =
        Pin::parse(Runner::Binary, "/opt/server", "", &sha256(), &many, false).unwrap_err();
    assert_eq!(refused.code, Code::BrokerRequestInvalid);
    let nul = vec!["a\0b".to_owned()];
    assert!(Pin::parse(Runner::Binary, "/opt/server", "", &sha256(), &nul, false).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unpinned_frame_starts_nothing() {
    let mut world = World::new();
    let server = json!({ "runner": "npx", "package": "example-server", "version": "latest", "integrity": SHA512 });
    let refused = world
        .send("mcp.list", list_body(CONNECTION, server))
        .await
        .unwrap_err();
    assert_eq!(refused.code, Code::HelperMcpUnpinned);
    let refused = world
        .send(
            "mcp.resolve",
            resolve_body("npx", "example-server", Some("^1.0.0")),
        )
        .await
        .unwrap_err();
    assert_eq!(refused.code, Code::HelperMcpUnpinned);
    assert!(world.mcp.servers().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_version_with_a_changed_integrity_is_refused() {
    let mut world = World::new();
    let mut fixture = NpmFixture::new(&world);
    let resolved = world
        .send(
            "mcp.resolve",
            resolve_body("npx", "example-server", Some("1.0.0")),
        )
        .await
        .unwrap();
    assert_eq!(resolved["integrity"], json!(fixture.integrity));
    assert_eq!(resolved["name"], "example-server");
    assert_eq!(resolved["bins"], json!(["example-server"]));
    let first = fixture.integrity.clone();
    fixture.republish_changed();
    assert_ne!(first, fixture.integrity);
    let refused = world
        .send(
            "mcp.resolve",
            resolve_body("npx", "example-server", Some("1.0.0")),
        )
        .await
        .unwrap_err();
    assert_eq!(
        (refused.code, refused.cause.as_deref()),
        (Code::HelperMcpUnpinned, Some("integrity_changed"))
    );
    // A pin naming the new bytes for the old version, approved here all the same, is refused
    // by the ledger before npm runs.
    let spec = serde_json::from_value(fixture.server(false)).unwrap();
    let approval =
        bma_mcphost::local::Approval::of(CONNECTION.parse().unwrap(), &spec, Some("ab".repeat(32)));
    bma_mcphost::local::add_pin(&world.scope.dirs.enrolment, &approval).unwrap();
    world.approves = false;
    let before = fixture.calls().len();
    let refused = world
        .send("mcp.list", list_body(CONNECTION, fixture.server(false)))
        .await
        .unwrap_err();
    assert_eq!(
        (refused.code, refused.cause.as_deref()),
        (Code::HelperMcpUnpinned, Some("integrity_changed"))
    );
    assert_eq!(fixture.calls().len(), before);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lock_whose_root_is_not_the_pin_is_refused_before_npm_ci() {
    let mut world = World::new();
    let fixture = NpmFixture::new(&world);
    let mut server: Value = fixture.server(false);
    // A pin the registry does not serve: the lock answers the real integrity.
    server["integrity"] = json!(SHA512);
    let refused = world
        .send("mcp.list", list_body(CONNECTION, server))
        .await
        .unwrap_err();
    assert_eq!(
        (refused.code, refused.cause.as_deref()),
        (Code::HelperMcpUnpinned, Some("integrity_changed"))
    );
    assert!(
        !fixture.calls().iter().any(|c| c.starts_with("ci")),
        "{:?}",
        fixture.calls()
    );
}
