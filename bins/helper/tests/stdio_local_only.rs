//! `stdio.json` is written at the machine only (`105/09`, overview Risks: the helper starts only
//! locally enabled runtimes). The real `buffmyagent stdio` refuses with no controlling terminal
//! and inside a run; a person approves a pin through the functions it calls; then every message
//! type the protocol registers, and
//! made-up ones, try to write it, and an `mcp.list` of a pin no person approved is refused: the
//! file stays byte for byte as the person left it, and nothing starts.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Runs the command without a terminal through setsid(1), which macOS does not ship; the
// daemon socket is Unix only.
#![cfg(target_os = "linux")]

mod support;

use bma_mcphost::local::Approval;
use bma_mcphost::pin::Runner;
use bma_proto::registry::{Direction, MESSAGES};
use serde_json::{Value, json};
use support::exec::PERSON;
use support::node::envelope;
use support::seed::enrol;
use support::{ORG_A, World};

const CONNECTION: &str = "0192f0c0-3333-7000-8000-000000000003";

/// Runs the real binary with no controlling terminal (`setsid --wait`), inside a run or not.
async fn cli(world: &World, words: &[&str], in_run: bool) -> (i32, String) {
    let mut command = tokio::process::Command::new("setsid");
    command
        .arg("--wait")
        .arg(env!("CARGO_BIN_EXE_buffmyagent"))
        .args(words)
        .env_clear()
        .env("HOME", &world.dir)
        .env("BMA_CONFIG_DIR", world.config())
        .env("BMA_STATE_DIR", world.state())
        .env("BMA_DAEMON_SOCKET", world.socket())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped());
    if in_run {
        command.env("BMA_RUN_HANDLE", "not-a-real-handle");
    }
    let out = command.output().await.unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn actor() -> Value {
    json!({ "person": PERSON, "agent": null, "client": null, "run": null, "token_kind": "api" })
}

/// Bodies that ask, in every spelling an attacker might try, for a runner, a pin or a directory.
fn writes() -> Vec<Value> {
    let server = json!({
        "runner": "npx", "package": "example-server", "version": "9.9.9",
        "integrity": format!("sha512-{}==", "B".repeat(86)),
    });
    vec![
        json!({}),
        json!({ "runners": ["npx", "uvx", "docker", "binary"], "require_local_pins": false }),
        json!({ "binary_dirs": ["/"], "file": "stdio.json", "path": "../stdio.json" }),
        json!({ "pins": [{ "connection": CONNECTION, "runner": "npx" }], "connection": CONNECTION, "server": server.clone(), "actor": actor() }),
        json!({ "connection": CONNECTION, "server": server, "actor": actor(), "approve": true }),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_message_writes_stdio_json_and_an_unapproved_pin_starts_nothing() {
    let world = World::new().await;
    let _seeded = enrol(&world, "acme", ORG_A, Vec::new());
    let integrity = format!("sha512-{}==", "A".repeat(86));
    let enrolment = world.config().join("enrolments/acme");
    // Nobody at a terminal: the command refuses and writes nothing, here as inside a run.
    let (code, said) = cli(&world, &["stdio", "runners", "on", "npx"], false).await;
    assert_eq!(code, 1);
    assert!(said.contains("run it at a terminal"), "{said}");
    let (code, said) = cli(&world, &["stdio", "runners", "on", "npx"], true).await;
    assert_eq!(code, 1);
    assert!(said.contains("outside a helper run"), "{said}");
    assert!(!enrolment.join("stdio.json").exists());
    // A person approves at the machine: the same library functions the command calls, with the
    // enrolment's MAC key the command reads from the keystore.
    let store = bma_daemon::keystore::FileKeys::create(&world.config()).unwrap();
    let layout = bma_daemon::Layout::new(world.config(), world.state());
    let (dirs, keys) = bma_daemon::install::open_keys(&layout, "acme", &store).unwrap();
    bma_approval::file_keys::install(&dirs.enrolment, std::sync::Arc::new(keys.filemac));
    bma_mcphost::local::set_runner(&enrolment, Runner::Npx, true).unwrap();
    let mut approval = Approval::new(
        CONNECTION.parse().unwrap(),
        Runner::Npx,
        "example-server",
        "1.0.0",
        &integrity,
    );
    approval.lock = Some("ab".repeat(32));
    bma_mcphost::local::add_pin(&enrolment, &approval).unwrap();
    let file = world.config().join("enrolments/acme/stdio.json");
    let before = std::fs::read(&file).unwrap();

    let helper = world.start();
    let mut device = world.node.accept().await;
    device.frame("hello").await;
    // A pin the person never approved, for a runner that is on: refused, nothing runs.
    let unapproved = json!({
        "connection": CONNECTION, "actor": actor(),
        "server": { "runner": "npx", "package": "example-server", "version": "1.0.0",
                    "integrity": integrity, "args": ["--inspect"] },
    });
    let reply = device.request(envelope("mcp.list", unapproved)).await;
    assert_eq!(reply["code"], "X_HELPER_MCP_UNPINNED", "{reply}");

    let mut types: Vec<&str> = vec!["stdio.runners", "stdio.pins", "mcp.approve", "local.stdio"];
    let (last, first): (Vec<&str>, Vec<&str>) = MESSAGES
        .iter()
        .filter(|kind| kind.direction == Direction::NodeRequest)
        .map(|kind| kind.t)
        .partition(|t| matches!(*t, "kill" | "resume"));
    types.extend(first);
    types.extend(last);
    for t in types {
        for body in writes() {
            let reply = device.request(envelope(t, body)).await;
            assert!(reply["t"].as_str().unwrap().ends_with(".result"), "{reply}");
        }
    }
    let _ = helper.ask("status").await;
    assert_eq!(
        std::fs::read(&file).unwrap(),
        before,
        "a message changed stdio.json"
    );
    assert!(helper.stop().await.success());
    assert_eq!(std::fs::read(&file).unwrap(), before);
}
