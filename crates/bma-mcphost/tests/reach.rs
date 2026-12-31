//! What a server the host starts may reach (decision 050 of the app's repository). The rules
//! themselves are tried in `bma-sandbox`; here it is that every server starts under them, that one
//! does not start where they cannot hold and nobody agreed, and that the person's exception counts.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// As `runners.rs`: servers are counted and cleaned up through `/proc`.
#![cfg(target_os = "linux")]

mod support;

use std::os::unix::net::UnixListener;
use std::path::PathBuf;

use bma_capability::Capability;
use bma_mcphost::local::{self, Allowed};
use bma_mcphost::reach::{ENDED_EARLY, NOT_AGREED};
use bma_sandbox::Exception;
use bma_types::Code;
use serde_json::{Value, json};
use support::*;

const KEY: &str = "MADE-UP-KEY-7f3a";

/// Plants a made-up key at `at` below the person's home.
fn plant(world: &World, at: &str) -> PathBuf {
    let file = world.dir.path().join("home").join(at);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, KEY).unwrap();
    file
}

/// Has the fake server do `script` first, in its own folder.
fn first(world: &World, script: &str) {
    let server =
        support::fake::SERVER.replacen("echo $$ > pid", &format!("echo $$ > pid\n{script}"), 1);
    support::fake::script(&world.server, &server);
}

/// What the one live server left in `file` of its own folder.
fn left(world: &World, file: &str) -> String {
    let servers = world.mcp.servers();
    let pid = servers.last().unwrap().pid();
    std::fs::read_to_string(world.workdir_of(pid).join(file)).unwrap()
}

/// The person allows `what` to the one server, as `buffmyagent stdio reach allow` writes it.
fn allow(world: &World, what: Exception) {
    let allowed = Allowed::new(CONNECTION.parse().unwrap(), what);
    assert!(local::allow(&world.scope.dirs.enrolment, allowed).unwrap());
}

async fn hello(world: &mut World, server: &Value) -> Result<(), bma_broker::Refusal> {
    let body = call_body(CONNECTION, server.clone(), "hello");
    world.send("mcp.call", body).await.map(|_| ())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_reads_no_key_and_nothing_of_the_helper() {
    let mut world = World::new();
    let key = plant(&world, ".ssh/id_test");
    let hidden = plant(&world, ".new-tool/session");
    let work = plant(&world, "code/readme");
    let ours = world.scope.dirs.enrolment.join(local::STDIO_FILE);
    let script = |file: &PathBuf, to: &str| format!("cat '{}' > {to} 2>&1\n", file.display());
    let all = script(&key, "key") + &script(&hidden, "hidden") + &script(&ours, "ours");
    first(&world, &(all + &script(&work, "work")));
    world.warm(&world.binary("normal")).await;
    for file in ["key", "hidden", "ours"] {
        let read = left(&world, file);
        assert!(read.contains("Permission denied"), "{file}: {read}");
    }
    // The same line reads what is the person's work.
    assert_eq!(left(&world, "work"), KEY);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_exception_counts_from_the_next_call_and_so_does_its_end() {
    let mut world = World::new();
    let file = plant(&world, ".new-tool/session");
    first(&world, &format!("cat '{}' > read 2>&1", file.display()));
    let server = world.binary("normal");
    let dir = world.scope.dirs.enrolment.clone();
    let connection = CONNECTION.parse().unwrap();
    world.warm(&server).await;
    assert!(left(&world, "read").contains("Permission denied"));
    assert!(
        local::allow(
            &dir,
            Allowed::new(connection, Exception::Read(file.clone()))
        )
        .unwrap()
    );
    world.warm(&server).await;
    assert_eq!(left(&world, "read"), KEY);
    assert!(local::disallow(&dir, connection, Some(&file)).unwrap());
    world.warm(&server).await;
    assert!(left(&world, "read").contains("Permission denied"));
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_starts_before_the_person_agreed_to_what_stays_open() {
    let mut world = World::new();
    let server = world.binary("normal");
    let open = bma_sandbox::here().unwrap();
    local::agree(&world.scope.dirs.enrolment, &[], false).unwrap();
    // It says so each time, however often an agent asks, and never "busy".
    for _ in 0..7 {
        let started = hello(&mut world, &server).await;
        if open.is_empty() {
            // This kernel holds all of it: there is nothing to agree to.
            started.unwrap();
            return;
        }
        let refused = started.unwrap_err();
        assert_eq!(refused.code, Code::HelperSandboxUnavailable);
        assert_eq!(refused.cause.as_deref(), Some(NOT_AGREED));
    }
    assert_eq!(world.mcp.probe().mcp_active, 0);
    local::agree(&world.scope.dirs.enrolment, &open, false).unwrap();
    hello(&mut world, &server).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_starts_where_a_place_stands_in_the_way_whatever_the_person_said() {
    let mut world = World::new();
    // A second name for a key of the helper's: no rule by folder can hold it.
    let key = world.scope.dirs.enrolment.join("a-key");
    std::fs::write(&key, KEY).unwrap();
    std::fs::hard_link(&key, world.dir.path().join("copy")).unwrap();
    let server = world.binary("normal");
    let refused = hello(&mut world, &server).await.unwrap_err();
    assert_eq!(refused.code, Code::HelperSandboxUnavailable);
    assert_eq!(refused.cause.as_deref(), Some("second_name"));
    assert_eq!(world.mcp.probe().mcp_active, 0);
    // They said "unprotected" of a kernel that held nothing. This one holds, so it says nothing of a
    // key: the server would start without any rule.
    let open = bma_sandbox::here().unwrap();
    local::agree(&world.scope.dirs.enrolment, &open, true).unwrap();
    let refused = hello(&mut world, &server).await.unwrap_err();
    assert_eq!(refused.cause.as_deref(), Some("second_name"));
    assert_eq!(world.mcp.probe().mcp_active, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_exception_opens_the_place_the_person_was_asked_about_and_no_other() {
    let mut world = World::new();
    let theirs = plant(&world, ".new-tool/session");
    plant(&world, ".ssh/session");
    let home = world.dir.path().join("home");
    std::fs::create_dir_all(home.join("work")).unwrap();
    // One way by a link, and one where nothing is yet.
    let (link, later) = (home.join("work/cfg"), home.join("work/later"));
    std::os::unix::fs::symlink("../.new-tool", &link).unwrap();
    let read = |from: &PathBuf, to: &str| format!("cat '{}'/session > {to} 2>&1\n", from.display());
    first(&world, &(read(&link, "cfg") + &read(&later, "later")));
    let server = world.binary("normal");
    allow(&world, Exception::Read(link.clone()));
    allow(&world, Exception::Read(later.clone()));
    world.warm(&server).await;
    assert_eq!(left(&world, "cfg"), KEY);
    // The server may write in `work`: it turns both to the keys. They count from the next call.
    std::fs::remove_file(&link).unwrap();
    for turned in [&link, &later] {
        std::os::unix::fs::symlink("../.ssh", turned).unwrap();
    }
    world.warm(&server).await;
    for file in ["cfg", "later"] {
        let read = left(&world, file);
        assert!(read.contains("Permission denied"), "{file}: {read}");
    }
    // Turned back, it opens what the person allowed, and nothing more.
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(theirs.parent().unwrap(), &link).unwrap();
    world.warm(&server).await;
    assert_eq!(left(&world, "cfg"), KEY);
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_starts_without_knowing_whose_machine_it_is() {
    let mut world = World::with(test_limits(), |config| config.person = None);
    let server = world.binary("normal");
    let refused = hello(&mut world, &server).await.unwrap_err();
    assert_eq!(refused.code, Code::HelperSandboxUnavailable);
    assert_eq!(refused.cause.as_deref(), Some("place"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_ends_early_under_the_rules_says_that_they_may_be_why() {
    let mut world = World::new();
    let file = plant(&world, ".new-tool/settings");
    first(
        &world,
        &format!("cat '{}' > /dev/null || exit 3", file.display()),
    );
    let server = world.binary("normal");
    let refused = hello(&mut world, &server).await.unwrap_err();
    assert_eq!(refused.cause.as_deref(), Some(ENDED_EARLY), "{refused:?}");
    // It waits longer each time, and the person's exception ends the wait at once.
    let again = hello(&mut world, &server).await.unwrap_err();
    assert_eq!(again.code, Code::HelperBusy);
    allow(&world, Exception::Read(file));
    hello(&mut world, &server).await.unwrap();
}

/// `docker` itself approved as a program of this machine: its command line is the definition's then,
/// and what holds it are the rules, which close the socket behind which containers are started.
#[tokio::test(flavor = "multi_thread")]
async fn a_binary_that_starts_containers_reaches_no_engine() {
    let mut world = World::new();
    world.server = world.dir.path().join("bin/docker");
    // In a short folder: the kernel takes no longer name for a socket.
    let engine = tempfile::tempdir().unwrap();
    let socket = engine.path().join("engine.sock");
    let _engine = UnixListener::bind(&socket).unwrap();
    let script = format!(
        "perl -e 'use Socket; socket(S, PF_UNIX, SOCK_STREAM, 0) and \
         connect(S, sockaddr_un(\"{}\")) and print \"reached\"; print \"done\"' > asked 2>&1",
        socket.display()
    );
    first(&world, &script);
    let mut server = world.binary("normal");
    server["args"] = json!([
        "normal",
        "run",
        "--privileged",
        "-v",
        "/:/host",
        "example/server"
    ]);
    world.warm(&server).await;
    assert_eq!(left(&world, "asked"), "done");
    // The person's own choice, with the question that says what it costs.
    allow(&world, Exception::Socket(socket));
    world.warm(&server).await;
    assert_eq!(left(&world, "asked"), "reacheddone");
}
