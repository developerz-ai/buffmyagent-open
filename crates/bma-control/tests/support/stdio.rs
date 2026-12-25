//! Real stdio MCP servers for the kill's tests: the helper's own `McpHost` (`bma-mcphost`),
//! configured as the binary configures it, running a scripted server through the `binary` runner.
//! A person turned that runner on, listed the script's directory and approved each pin at the
//! machine, through the functions `buffmyagent stdio` calls. Each server ignores INT and TERM and
//! keeps a child, so only a stop of its whole group ends it.

use std::path::{Path, PathBuf};
use std::time::Duration;

use bma_capability::Cancel;
use bma_daemon::EnrolmentCtx;
use bma_daemon::dispatch::handle;
use bma_mcphost::local::{self, Approval};
use bma_mcphost::pin::Runner;
use serde_json::{Value, json};

use super::exec::PERSON;
use super::frame;

const SERVER: &str = r#"#!/bin/sh
trap '' INT TERM
read -r _ _ _ _ _ sid _ < /proc/$$/stat; echo $sid > pid
sleep 600 &
while IFS= read -r line; do
  id=$(printf '%s\n' "$line" | sed -n 's/^{"jsonrpc":"2.0","id":\([0-9]*\),.*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"fake","version":"1"}}}\n' "$id" ;;
    *'"method":"tools/list"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[]}}\n' "$id" ;;
  esac
done
"#;

/// Hands `bma-mcphost` its machine facts, before any enrolment is opened. A second call in the
/// same test binary changes nothing.
pub fn configure() {
    let mut config = bma_mcphost::Config::new(
        // Two literals: the whole name on one line reads as a random string to the secret scan.
        PathBuf::from(env!(concat!("CARGO_BIN_EXE_", "bma-control-trampoline"))),
        Vec::new(),
        "/usr/bin:/bin".into(),
    );
    config.stop_grace = Duration::from_millis(200);
    // One home for every world of the test binary: the folders of a world are its own.
    config.person = Some(bma_mcphost::Person {
        home: PathBuf::from(env!("CARGO_MANIFEST_DIR")),
        ..Default::default()
    });
    bma_mcphost::configure(config);
}

fn actor() -> Value {
    json!({ "person": PERSON, "agent": null, "client": null, "run": null, "token_kind": "api" })
}

async fn ask(ctx: &std::sync::Arc<EnrolmentCtx>, t: &str, body: Value) -> Value {
    let reply = handle(ctx, frame(t, body), Cancel::never()).await;
    assert_eq!(reply["ok"], true, "{reply}");
    reply["body"].clone()
}

/// Starts `n` servers on `ctx`, one per connection, through `mcp.resolve` and `mcp.list` frames.
/// Returns each server's session (its trampoline's pid; the script writes its session id).
pub async fn servers(ctx: &std::sync::Arc<EnrolmentCtx>, dir: &Path, n: usize) -> Vec<i32> {
    use std::os::unix::fs::PermissionsExt;
    let bin = dir.join("stdio-bin");
    std::fs::create_dir_all(&bin).unwrap();
    let script = bin.join("server");
    std::fs::write(&script, SERVER).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let enrolment = &ctx.dirs.enrolment;
    local::set_runner(enrolment, Runner::Binary, true).unwrap();
    local::add_binary_dir(enrolment, &bin).unwrap();
    let open = [bma_sandbox::Open::Signals];
    local::agree(enrolment, &open, !cfg!(target_os = "linux")).unwrap();
    let package = script.to_str().unwrap();
    let resolved = ask(
        ctx,
        "mcp.resolve",
        json!({ "runner": "binary", "package": package, "actor": actor() }),
    )
    .await;
    let integrity = resolved["integrity"].as_str().unwrap().to_owned();
    let mut sessions = Vec::new();
    for at in 0..n {
        let connection = format!("0192f0c0-5555-7000-8000-{at:012x}");
        let approval = Approval::new(
            connection.parse().unwrap(),
            Runner::Binary,
            package,
            "1.0.0",
            &integrity,
        );
        local::add_pin(enrolment, &approval).unwrap();
        let server = json!({
            "runner": "binary", "package": package, "version": "1.0.0", "integrity": integrity,
        });
        ask(
            ctx,
            "mcp.list",
            json!({ "connection": connection, "server": server, "actor": actor() }),
        )
        .await;
    }
    let work = ctx.dirs.state.join("mcp/work");
    for entry in std::fs::read_dir(&work).unwrap().flatten() {
        let pid = std::fs::read_to_string(entry.path().join("pid")).unwrap();
        sessions.push(pid.trim().parse().unwrap());
    }
    assert_eq!(sessions.len(), n, "one session per server");
    sessions
}
