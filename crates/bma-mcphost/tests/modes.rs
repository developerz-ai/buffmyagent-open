//! A server that is kept to a mode: one its definition asks for, or one the person chose at the
//! machine. The closer of the two counts, from the next call on. What a mode closes is tried in
//! `bma-sandbox`; here it is that a server gets the mode it was to have, or does not start.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// As `runners.rs`: servers are counted and cleaned up through `/proc`.
#![cfg(target_os = "linux")]

mod support;

use bma_capability::Capability;
use bma_mcphost::digest::server_digest;
use bma_mcphost::local;
use bma_mcphost::message::ServerSpec;
use bma_mcphost::mode::{CONTAINER, INSTALL_SCRIPTS};
use bma_mcphost::reach::ENDED_EARLY;
use bma_sandbox::{Exception, Mode};
use bma_types::Code;
use serde_json::{Value, json};
use support::npm::NpmFixture;
use support::*;

const WORK: &str = "their-work";

/// A world whose server says in `mode` how close it is kept, by what it reaches: the person's work,
/// and a socket of the network.
fn world() -> World {
    let world = World::new();
    let work = world.dir.path().join("home/code");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(work.join("readme"), WORK).unwrap();
    let script = format!(
        "mode=none\ncat '{}'/readme > /dev/null 2>&1 || mode=fs\n\
         perl -MSocket -e 'socket(S, PF_INET, SOCK_STREAM, 0) or exit 1' || mode=fs_nonet\n\
         echo $mode > mode\nmode=\"$1\"",
        work.display()
    );
    let server =
        support::fake::SERVER.replacen("echo $$ > pid", &format!("echo $$ > pid\n{script}"), 1);
    support::fake::script(&world.server, &server);
    world
}

/// The fake server, whose definition asks for `mode`.
fn asking(world: &World, mode: &str) -> Value {
    let mut server = world.binary("normal");
    server["sandbox"] = json!(mode);
    server
}

fn choose(world: &World, mode: Mode) {
    let connection = CONNECTION.parse().unwrap();
    local::set_mode(&world.scope.dirs.enrolment, connection, mode).unwrap();
}

/// How close the live server found itself kept.
fn found(world: &World) -> String {
    let pid = world.mcp.servers().last().unwrap().pid();
    let said = std::fs::read_to_string(world.workdir_of(pid).join("mode")).unwrap();
    said.trim().to_owned()
}

async fn cause(world: &mut World, server: Value) -> Option<String> {
    let body = call_body(CONNECTION, server, "hello");
    let refused = world.send("mcp.call", body).await.unwrap_err();
    assert_eq!(refused.code, Code::HelperSandboxUnavailable, "{refused:?}");
    assert_eq!(world.mcp.probe().mcp_active, 0);
    refused.cause
}

#[tokio::test(flavor = "multi_thread")]
async fn the_closer_of_what_is_asked_for_and_what_the_person_chose_counts_from_the_next_call() {
    let mut world = world();
    for (asked, chosen, kept) in [
        ("off", Mode::None, "none"),
        ("fs", Mode::None, "fs"),
        ("fs_nonet", Mode::None, "fs_nonet"),
        // The definition was changed to ask for less, or for nothing.
        ("fs", Mode::FsNonet, "fs_nonet"),
        ("none", Mode::Fs, "fs"),
        ("fs_nonet", Mode::Fs, "fs_nonet"),
        ("none", Mode::None, "none"),
    ] {
        choose(&world, chosen);
        let server = asking(&world, asked);
        world.warm(&server).await;
        assert_eq!(found(&world), kept, "asked {asked}, chosen {chosen:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_place_the_person_opened_is_open_in_a_mode() {
    let mut world = world();
    let work = world.dir.path().join("home/code");
    let allowed = local::Allowed::new(CONNECTION.parse().unwrap(), Exception::Read(work));
    assert!(local::allow(&world.scope.dirs.enrolment, allowed).unwrap());
    let server = asking(&world, "fs");
    world.warm(&server).await;
    assert_eq!(found(&world), "none");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_ends_in_a_mode_starts_at_once_when_the_person_takes_it_back() {
    let mut world = world();
    let work = world.dir.path().join("home/code/readme");
    let needs = format!(
        "echo $$ > pid\ncat '{}' > /dev/null || exit 3",
        work.display()
    );
    let server = support::fake::SERVER.replacen("echo $$ > pid", &needs, 1);
    support::fake::script(&world.server, &server);
    choose(&world, Mode::Fs);
    let server = world.binary("normal");
    let body = call_body(CONNECTION, server.clone(), "hello");
    let refused = world.send("mcp.call", body).await.unwrap_err();
    assert_eq!(refused.cause.as_deref(), Some(ENDED_EARLY), "{refused:?}");
    // No wait for the failed start before: it was another server.
    choose(&world, Mode::None);
    world.warm(&server).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mode_that_cannot_be_given_starts_nothing() {
    let mut world = world();
    for unknown in ["strict", "FS", ""] {
        let server = asking(&world, unknown);
        assert_eq!(cause(&mut world, server).await.as_deref(), Some("mode"));
    }
    // One socket is every socket before Linux 7.1.
    if !bma_sandbox::sockets_one_by_one() {
        let connection = CONNECTION.parse().unwrap();
        let dir = world.scope.dirs.enrolment.clone();
        let socket = local::Allowed::new(connection, Exception::OwnSockets);
        assert!(local::allow(&dir, socket).unwrap());
        let server = asking(&world, "fs");
        let refused = cause(&mut world, server).await;
        assert_eq!(refused.as_deref(), Some("every_socket"));
        assert!(local::disallow(&dir, connection, None).unwrap());
    }
    let digest = format!("example/server@sha256:{}", "cd".repeat(32));
    let docker =
        json!({ "runner": "docker", "package": digest, "version": "1.0", "sandbox": "fs" });
    assert_eq!(cause(&mut world, docker).await.as_deref(), Some(CONTAINER));
}

/// The scripts of a package need the network `npm` and `uv` fetch it with. Told before anything is
/// installed, by whichever side the mode comes from.
#[tokio::test(flavor = "multi_thread")]
async fn a_package_that_runs_scripts_is_not_installed_for_a_server_without_a_network() {
    let mut world = world();
    let package = NpmFixture::new(&world);
    choose(&world, Mode::FsNonet);
    let refused = cause(&mut world, package.server(true)).await;
    assert_eq!(refused.as_deref(), Some(INSTALL_SCRIPTS));
    let ran = package.calls();
    assert!(!ran.iter().any(|call| call.starts_with("ci")), "{ran:?}");
    // It is that package's scripts: without them the same server starts.
    world.warm(&package.server(false)).await;
}

#[test]
fn an_approval_for_a_server_in_a_mode_is_none_for_the_same_one_without() {
    let digest = |mode: Option<&str>| {
        let server = json!({
            "runner": "npx", "package": "example-server", "version": "1.0.0",
            "integrity": "sha512-x", "sandbox": mode,
        });
        let spec: ServerSpec = serde_json::from_value(server).unwrap();
        server_digest(&spec).unwrap()
    };
    let plain = digest(None);
    // As it was before there were modes: an approval in progress stays good.
    assert_eq!(digest(Some("off")), plain);
    assert_eq!(digest(Some("none")), plain);
    assert_ne!(digest(Some("fs")), plain);
    assert_ne!(digest(Some("fs")), digest(Some("fs_nonet")));
}
