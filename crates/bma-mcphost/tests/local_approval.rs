//! The helper starts only what a person enabled at this machine (`105/09`, overview Risks): every
//! runner is off until `buffmyagent stdio runners on`, and a pin runs only once a person approved
//! it here with `buffmyagent stdio pins add`. A cloud that sends a registry package and its real
//! integrity, a changed argument, another variable or install scripts starts nothing. The file
//! is read on every call, so a change at the machine applies at once, and a file that does not
//! read refuses everything.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Servers are counted and cleaned up through `/proc` (tests/support/procs.rs), and bma-proc's
// supervision is proven on Linux only (no /proc on macOS, no spawner on Windows yet).
#![cfg(target_os = "linux")]

mod support;

use bma_mcphost::local::{self, STDIO_FILE};
use bma_mcphost::pin::Runner;
use bma_types::Code;
use serde_json::{Value, json};
use support::procs::running_under;
use support::*;

fn refusal(world: &World, refused: &bma_broker::Refusal) -> (Code, Option<String>) {
    assert!(world.mcp.servers().is_empty(), "a server started");
    assert!(running_under(world.dir.path()).is_empty(), "a process ran");
    (refused.code, refused.cause.clone())
}

fn unpinned() -> (Code, Option<String>) {
    (Code::HelperMcpUnpinned, Some("not_approved_here".into()))
}

#[tokio::test(flavor = "multi_thread")]
async fn every_runner_is_off_until_a_person_turns_it_on_here() {
    let mut world = World::strict();
    let resolve = resolve_body("npx", "example-server", Some("1.0.0"));
    let refused = world.send("mcp.resolve", resolve).await.unwrap_err();
    assert_eq!(
        refusal(&world, &refused),
        (Code::HelperUnsupported, Some("runner_off".into()))
    );
    let server = world.binary("normal");
    let refused = world
        .send("mcp.list", list_body(CONNECTION, server))
        .await
        .unwrap_err();
    assert_eq!(
        refusal(&world, &refused),
        (Code::HelperUnsupported, Some("runner_off".into()))
    );
}

/// What a person took back must not return with a power loss after they were told it is gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_whose_folder_cannot_be_synced_is_an_error() {
    use std::os::unix::fs::PermissionsExt;
    let world = World::strict();
    let dir = &world.scope.dirs.enrolment;
    let rights = |mode| std::fs::Permissions::from_mode(mode);
    // Files can be made and renamed in it, and it cannot be opened.
    std::fs::set_permissions(dir, rights(0o300)).unwrap();
    let readable = std::fs::File::open(dir).is_ok();
    let written = local::set_runner(dir, Runner::Npx, true);
    std::fs::set_permissions(dir, rights(0o700)).unwrap();
    // Root opens every folder: nothing to refuse there.
    assert_eq!(written.is_ok(), readable);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pin_the_cloud_sends_that_no_person_approved_here_starts_nothing() {
    let mut world = World::strict();
    world.enable_runners();
    let server = world.binary("normal");
    let refused = world
        .send("mcp.list", list_body(CONNECTION, server.clone()))
        .await
        .unwrap_err();
    assert_eq!(refusal(&world, &refused), unpinned());
    let refused = world
        .send("mcp.call", call_body(CONNECTION, server.clone(), "hello"))
        .await
        .unwrap_err();
    assert_eq!(refusal(&world, &refused), unpinned());
    assert_eq!(world.gate.seen.load(std::sync::atomic::Ordering::SeqCst), 0);

    // Approved for this connection only: another connection naming the same pin is refused.
    world.approve(CONNECTION, &server);
    let refused = world
        .send("mcp.list", list_body(OTHER_CONNECTION, server.clone()))
        .await
        .unwrap_err();
    assert_eq!(refusal(&world, &refused), unpinned());

    // Each field the person approved is bound: args, env names, install scripts, integrity.
    let changed: Vec<Value> = vec![
        with(&server, "args", json!(["--inspect=0.0.0.0:9229"])),
        with(&server, "env", json!([{ "name": "EXTRA", "value": "1" }])),
        with(&server, "install_scripts", json!(true)),
        with(&server, "version", json!("2.0.0")),
    ];
    for spec in changed {
        let refused = world
            .send("mcp.list", list_body(CONNECTION, spec))
            .await
            .unwrap_err();
        assert_eq!(refusal(&world, &refused), unpinned());
    }
    world
        .send("mcp.list", list_body(CONNECTION, server))
        .await
        .unwrap();
}

fn with(server: &Value, field: &str, value: Value) -> Value {
    let mut changed = server.clone();
    changed[field] = value;
    changed
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_at_the_machine_applies_without_a_restart_and_a_bad_file_refuses_all() {
    let mut world = World::strict();
    world.enable_runners();
    let server = world.binary("normal");
    world.approve(CONNECTION, &server);
    world
        .send("mcp.call", call_body(CONNECTION, server.clone(), "hello"))
        .await
        .unwrap();
    let dir = world.scope.dirs.enrolment.clone();
    let connection = CONNECTION.parse().unwrap();
    assert!(local::remove_pins(&dir, connection).unwrap());
    let refused = world
        .send("mcp.call", call_body(CONNECTION, server.clone(), "hello"))
        .await
        .unwrap_err();
    assert_eq!(
        (refused.code, refused.cause.as_deref()),
        (Code::HelperMcpUnpinned, Some("not_approved_here"))
    );
    world.approve(CONNECTION, &server);
    assert!(local::set_runner(&dir, Runner::Binary, false).unwrap());
    let refused = world
        .send("mcp.call", call_body(CONNECTION, server.clone(), "hello"))
        .await
        .unwrap_err();
    assert_eq!(refused.cause.as_deref(), Some("runner_off"));

    // A file no holder of the key wrote reads as everything off, and a command never
    // overwrites it.
    std::fs::write(dir.join(STDIO_FILE), b"{ not json").unwrap();
    let refused = world
        .send("mcp.list", list_body(CONNECTION, server.clone()))
        .await
        .unwrap_err();
    assert_eq!(
        (refused.code, refused.cause.as_deref()),
        (Code::HelperUnsupported, Some("runner_off"))
    );
    assert!(local::set_runner(&dir, Runner::Binary, true).is_err());
    assert_eq!(
        std::fs::read(dir.join(STDIO_FILE)).unwrap(),
        b"{ not json".to_vec()
    );
    // Sealed, but not of this shape: everything refused.
    let key = bma_approval::file_keys::for_dir(&dir).unwrap();
    let sealed = bma_approval::sealed::seal(&key, b"{ not json");
    std::fs::write(dir.join(STDIO_FILE), &sealed).unwrap();
    let refused = world
        .send("mcp.list", list_body(CONNECTION, server))
        .await
        .unwrap_err();
    assert_eq!(
        (refused.code, refused.cause.as_deref()),
        (Code::HelperEnrolmentInvalid, Some("stdio_json"))
    );
    assert!(local::set_runner(&dir, Runner::Binary, true).is_err());
    assert_eq!(std::fs::read(dir.join(STDIO_FILE)).unwrap(), sealed);
}

#[test]
fn the_file_is_private_and_a_bad_pin_is_never_written() {
    let dir = scratch();
    let enrolment = dir.path().join("config");
    std::fs::create_dir_all(&enrolment).unwrap();
    keyed(&enrolment);
    assert!(local::set_runner(&enrolment, Runner::Npx, true).unwrap());
    assert!(!local::set_runner(&enrolment, Runner::Npx, true).unwrap());
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(enrolment.join(STDIO_FILE))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    let before = std::fs::read(enrolment.join(STDIO_FILE)).unwrap();
    // A helper from before 105/12 refuses a file with a name it does not know.
    let text = String::from_utf8(before.clone()).unwrap();
    for later in ["reach", "agreed", "unprotected"] {
        assert!(!text.contains(later), "{text}");
    }
    let connection = CONNECTION.parse().unwrap();
    for bad in [
        local::Approval::new(connection, Runner::Npx, "example-server", "^1.0.0", ""),
        local::Approval::new(connection, Runner::Binary, "relative/path", "", ""),
    ] {
        assert!(local::add_pin(&enrolment, &bad).is_err());
    }
    let mut env = local::Approval::new(connection, Runner::Npx, "example-server", "1.0.0", "");
    env.integrity = format!("sha512-{}", "A".repeat(86) + "==");
    env.env = vec![bma_mcphost::var::Var::secret("LD_PRELOAD", None)];
    assert!(local::add_pin(&enrolment, &env).is_err());
    assert_eq!(std::fs::read(enrolment.join(STDIO_FILE)).unwrap(), before);
    let settings = local::Local::load(&enrolment).unwrap();
    assert!(settings.require_local_pins(), "on by default");
    assert!(settings.runner_on(Runner::Npx));
    assert!(!settings.runner_on(Runner::Docker));
}
