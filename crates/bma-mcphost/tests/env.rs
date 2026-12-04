//! A server's environment: only the listed variables, the secret only where the spec puts it
//! (the child's own environment), never in its arguments, in a file, or in what it answers.
//! Names that would steer a runner are refused, and a secret sealed for connector A never
//! enters connector B's server.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Servers are counted and cleaned up through `/proc` (tests/support/procs.rs), and bma-proc's
// supervision is proven on Linux only (no /proc on macOS, no spawner on Windows yet).
#![cfg(target_os = "linux")]

mod support;

use std::collections::BTreeSet;
use std::path::Path;

use bma_types::{Code, ConnectionId};
use bma_vault::Injection;
use serde_json::{Value, json};
use support::procs::running_under;
use support::*;

fn marker(connection: &str) -> String {
    bma_exec::stdio_env::marker(connection.parse::<ConnectionId>().unwrap())
}

/// The fake server with `API_TOKEN` from a secret sealed for `sealed_for`, and one literal.
fn with_secret(world: &World, secret: &str, sealed_for: &str, connection: &str) -> Value {
    let item = item_id(1);
    let items = vec![sealed(
        item,
        secret.as_bytes(),
        &[&marker(sealed_for)],
        Injection::Env {
            name: "API_TOKEN".into(),
        },
    )];
    let mut server = world.binary("normal");
    server["env"] = json!([
        { "name": "API_TOKEN", "reference": "bma://token", "item": item.to_string() },
        { "name": "PLAIN_SETTING", "value": "plain-value" },
    ]);
    let mut body = call_body(connection, server, "hello");
    body["items"] = json!(items);
    body
}

fn files_holding(dir: &Path, needle: &[u8], found: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            files_holding(&path, needle, found);
        } else if kind.is_file() {
            let bytes = std::fs::read(&path).unwrap_or_default();
            if bytes.windows(needle.len()).any(|w| w == needle) {
                found.push(path.display().to_string());
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_child_holds_only_the_listed_variables_and_the_secret_nowhere_else() {
    let mut world = World::new();
    let secret = canary();
    let body = with_secret(&world, &secret, CONNECTION, CONNECTION);
    world.send("mcp.call", body).await.unwrap();
    // The server program: its trampoline is not dumpable.
    let pid = support::procs::program_of(world.mcp.servers()[0].pid()).unwrap();
    let environ = std::fs::read(format!("/proc/{pid}/environ")).unwrap();
    let vars: Vec<(String, String)> = environ
        .split(|b| *b == 0)
        .filter(|v| !v.is_empty())
        .map(|v| {
            let text = String::from_utf8(v.to_vec()).unwrap();
            let (name, value) = text.split_once('=').unwrap();
            (name.to_owned(), value.to_owned())
        })
        .collect();
    let names: BTreeSet<&str> = vars.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        BTreeSet::from(["API_TOKEN", "HOME", "PATH", "PLAIN_SETTING", "TMPDIR"])
    );
    assert!(vars.contains(&("API_TOKEN".into(), secret.clone())));
    let home = vars.iter().find(|(n, _)| n == "HOME").unwrap().1.clone();
    assert!(
        Path::new(&home).starts_with(world.dir.path()),
        "a private HOME"
    );
    let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap();
    assert!(
        !cmdline
            .windows(secret.len())
            .any(|w| w == secret.as_bytes()),
        "not in argv"
    );
    let mut found = Vec::new();
    files_holding(world.dir.path(), secret.as_bytes(), &mut found);
    assert_eq!(
        found,
        Vec::<String>::new(),
        "no file under the state directory holds it"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_prints_its_secret_answers_it_scrubbed() {
    let mut world = World::new();
    let secret = canary();
    let mut body = with_secret(&world, &secret, CONNECTION, CONNECTION);
    body["tool"] = json!("echo_secret");
    let answer = world.send("mcp.call", body).await.unwrap();
    let text = text_of(&answer);
    assert!(text.starts_with("the token is "), "{text}");
    assert!(!text.contains(&secret));
    assert!(text.contains(std::str::from_utf8(bma_broker::REDACTED).unwrap()));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_secret_sealed_for_another_connector_never_starts_a_server() {
    let mut world = World::new();
    let secret = canary();
    let body = with_secret(&world, &secret, CONNECTION, OTHER_CONNECTION);
    let refused = world.send("mcp.call", body).await.unwrap_err();
    assert_eq!(refused.code, Code::SecretBindingMismatch);
    assert!(running_under(world.dir.path()).is_empty());
    assert_eq!(world.mcp.servers().len(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn names_that_would_hijack_a_runner_are_refused_without_echo() {
    let mut world = World::new();
    for name in [
        "NODE_OPTIONS",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "PATH",
        "HOME",
        "npm_config_registry",
        "NPM_CONFIG_REGISTRY",
        "UV_INDEX_URL",
        "PIP_INDEX_URL",
        "DOCKER_HOST",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "HTTPS_PROXY",
        "NO_PROXY",
        "BASH_ENV",
        "BMA_RUN_HANDLE",
        "GIT_SSH_COMMAND",
        "lower_case",
    ] {
        let mut server = world.binary("normal");
        server["env"] = json!([{ "name": name, "value": "hijack-value-xyz" }]);
        let refused = world
            .send("mcp.call", call_body(CONNECTION, server, "hello"))
            .await
            .unwrap_err();
        assert_eq!(
            (refused.code, refused.cause.as_deref()),
            (Code::BrokerRequestInvalid, Some("env")),
            "{name}"
        );
        assert!(!format!("{refused:?}").contains("hijack-value-xyz"));
    }
    for env in [
        json!([{ "name": "OK_NAME", "value": "a\u{0}b" }]),
        json!([{ "name": "OK_NAME" }]),
        json!([{ "name": "OK_NAME", "value": "x" }, { "name": "OK_NAME", "value": "y" }]),
        json!([{ "name": "OK_NAME", "value": "x", "reference": "bma://t", "item": item_id(1).to_string() }]),
    ] {
        let mut server = world.binary("normal");
        server["env"] = env;
        let refused = world
            .send("mcp.call", call_body(CONNECTION, server, "hello"))
            .await
            .unwrap_err();
        assert_eq!(refused.code, Code::BrokerRequestInvalid);
    }
    assert_eq!(world.mcp.servers().len(), 0, "no server was started");
    assert_eq!(world.gate.seen.load(std::sync::atomic::Ordering::SeqCst), 0);
}
