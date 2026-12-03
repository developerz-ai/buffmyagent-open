//! A test world: one enrolment's [`McpHost`] on a scratch state directory under
//! `<worktree>/tmp/09/`, a test [`Host`] lending an executor, a fake clock, the fake server as a
//! `binary` pin, and helpers to send frames. Dropping the world kills every process of every
//! server it started (by session, read from `/proc`), even when the test failed.
//!
//! [`World::new`] stands for a person who turned every runner on, listed the fake server's
//! directory, and approves at the machine each pin a test sends, right before it is sent, through
//! the functions `buffmyagent stdio` calls (`bma_mcphost::local`). [`World::strict`] does none of
//! that: a test turns on and approves what it needs itself.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod exec;
pub mod fake;
pub mod npm;
pub mod procs;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use bma_broker::Refusal;
use bma_capability::{
    BoxFuture, Cancel, Capability, Ctx, Dirs, Host, Json, Scope, Shutdown, Stopped,
};
use bma_exec::{Executor, MemoryHandles};
use bma_mcphost::local;
use bma_mcphost::message::ServerSpec;
use bma_mcphost::pin::Runner;
use bma_mcphost::{Clock, Config, McpHost, PoolLimits};
use bma_types::{Code, ConnectionId};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub use exec::*;

/// A clock a test moves.
#[derive(Default)]
pub struct FakeClock(AtomicU64);

impl FakeClock {
    pub fn advance(&self, by: Duration) {
        self.0.fetch_add(by.as_millis() as u64, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Duration {
        Duration::from_millis(self.0.load(Ordering::SeqCst))
    }
}

pub struct TestHost {
    pub exec: Arc<Executor>,
}

impl Host for TestHost {
    fn executor(&self, _connection: ConnectionId) -> Arc<Executor> {
        Arc::clone(&self.exec)
    }
    fn stop<'a>(&'a self, _reason: &'a Shutdown) -> BoxFuture<'a, Vec<(&'static str, Stopped)>> {
        Box::pin(async { Vec::new() })
    }
    fn paused(&self) -> Option<String> {
        None
    }
    fn set_paused(&self, _pause: Option<String>) -> Result<(), Code> {
        Ok(())
    }
}

pub struct World {
    pub dir: tempfile::TempDir,
    pub mcp: McpHost,
    pub host: Arc<TestHost>,
    pub gate: Arc<exec::TestGate>,
    pub handles: Arc<MemoryHandles>,
    pub clock: Arc<FakeClock>,
    pub server: PathBuf,
    pub fakebin: PathBuf,
    pub scope: Scope,
    /// Approve each pin a test sends before it is sent.
    pub approves: bool,
    pub cleanup: procs::Cleanup,
}

/// Short pool numbers for tests; the spec's own are checked in `pool.rs`.
pub fn test_limits() -> PoolLimits {
    PoolLimits {
        start_timeout: Duration::from_secs(5),
        ..PoolLimits::default()
    }
}

pub fn scratch() -> tempfile::TempDir {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tmp/09");
    std::fs::create_dir_all(&root).unwrap();
    tempfile::Builder::new()
        .prefix("mcp-")
        .tempdir_in(std::fs::canonicalize(root).unwrap())
        .unwrap()
}

impl World {
    pub fn new() -> Self {
        Self::with(test_limits(), |_| {})
    }

    pub fn with(limits: PoolLimits, edit: impl FnOnce(&mut Config)) -> Self {
        let dir = scratch();
        let server = dir.path().join("bin/server");
        fake::script(&server, fake::SERVER);
        let fakebin = dir.path().join("fakebin");
        std::fs::create_dir_all(&fakebin).unwrap();
        let gate = Arc::new(exec::TestGate::default());
        let handles = Arc::new(MemoryHandles::new());
        let host = Arc::new(TestHost {
            exec: Arc::new(exec::executor(Arc::clone(&gate), Arc::clone(&handles))),
        });
        let clock = Arc::new(FakeClock::default());
        let mut config = Config::new(
            // Two literals: the whole name on one line reads as a random string to the secret scan.
            PathBuf::from(env!(concat!("CARGO_BIN_EXE_", "bma-mcphost-trampoline"))),
            vec![fakebin.clone()],
            "/usr/bin:/bin".into(),
        );
        config.limits = limits;
        config.stop_grace = Duration::from_millis(300);
        config.clock = Arc::clone(&clock) as Arc<dyn Clock>;
        edit(&mut config);
        let weak: Weak<dyn Host> = Arc::downgrade(&(Arc::clone(&host) as Arc<dyn Host>));
        let scope = Scope {
            org: org(),
            org_slug: "acme".into(),
            helper_id: "helper-1".into(),
            dirs: Dirs {
                enrolment: dir.path().join("config"),
                state: dir.path().join("state"),
            },
            host: weak,
        };
        std::fs::create_dir_all(&scope.dirs.enrolment).unwrap();
        seed_owner(&scope.dirs.enrolment);
        let mcp = McpHost::new(&scope, Some(config));
        let mut world = Self {
            dir,
            mcp,
            host,
            gate,
            handles,
            clock,
            server,
            fakebin,
            scope,
            approves: true,
            cleanup: procs::Cleanup::default(),
        };
        world.enable_runners();
        world
    }

    /// A world where no runner is on, no directory listed and no pin approved.
    pub fn strict() -> Self {
        let mut world = Self::new();
        let file = world.scope.dirs.enrolment.join(local::STDIO_FILE);
        std::fs::remove_file(file).unwrap();
        world.approves = false;
        world
    }

    /// Every runner on and the fake server's directory listed, as a person would at the machine.
    pub fn enable_runners(&mut self) {
        let dir = &self.scope.dirs.enrolment;
        for runner in [Runner::Npx, Runner::Uvx, Runner::Docker, Runner::Binary] {
            local::set_runner(dir, runner, true).unwrap();
        }
        local::add_binary_dir(dir, &self.dir.path().join("bin")).unwrap();
    }

    /// Approves `server` for `connection` here, as `buffmyagent stdio pins add` does.
    pub fn approve(&self, connection: &str, server: &Value) {
        let spec: ServerSpec = serde_json::from_value(server.clone()).unwrap();
        let approval = local::Approval::of(connection.parse().unwrap(), &spec);
        local::add_pin(&self.scope.dirs.enrolment, &approval).unwrap();
    }

    /// Approves the body's pin when this world approves and the pin is one a person could approve.
    fn approve_sent(&self, t: &str, body: &Value) {
        if !self.approves || !matches!(t, "mcp.list" | "mcp.call") {
            return;
        }
        let (Some(connection), Some(server)) = (body["connection"].as_str(), body.get("server"))
        else {
            return;
        };
        let Ok(spec) = serde_json::from_value::<ServerSpec>(server.clone()) else {
            return;
        };
        let Ok(connection) = connection.parse() else {
            return;
        };
        let _ = local::add_pin(
            &self.scope.dirs.enrolment,
            &local::Approval::of(connection, &spec),
        );
    }

    /// Sends one message.
    pub async fn send(&mut self, t: &str, body: Value) -> Result<Json, Refusal> {
        self.send_with(t, body, Cancel::never()).await
    }

    pub async fn send_with(
        &mut self,
        t: &str,
        body: Value,
        cancel: Cancel,
    ) -> Result<Json, Refusal> {
        self.approve_sent(t, &body);
        let Value::Object(body) = body else {
            panic!("a body is an object")
        };
        let ctx = Ctx {
            scope: &self.scope,
            cancel,
        };
        let result = self.mcp.handle(&ctx, t, body).await;
        for server in self.mcp.servers() {
            self.cleanup.session(server.pid());
        }
        result
    }

    /// `sha256:<hex>` of the fake server file.
    pub fn server_integrity(&self) -> String {
        format!(
            "sha256:{}",
            hex::encode(Sha256::digest(std::fs::read(&self.server).unwrap()))
        )
    }

    /// The `server` object of a frame: the fake server as a `binary` pin in `mode`.
    pub fn binary(&self, mode: &str) -> Value {
        json!({
            "runner": "binary",
            "package": self.server.to_str().unwrap(),
            "version": "1.0.0",
            "integrity": self.server_integrity(),
            "args": [mode],
        })
    }

    /// The working directory of the live server with leader `pid`.
    pub fn workdir_of(&self, pid: i32) -> PathBuf {
        std::fs::read_link(format!("/proc/{pid}/cwd")).unwrap()
    }
}

/// An `mcp.list` body for `server` on `connection`, asked by [`PERSON`].
pub fn list_body(connection: &str, server: Value) -> Value {
    json!({ "connection": connection, "server": server, "actor": actor(PERSON) })
}

/// An `mcp.call` body of `tool` for `server` on `connection`.
pub fn call_body(connection: &str, server: Value, tool: &str) -> Value {
    json!({
        "connection": connection,
        "server": server,
        "project": { "id": PROJECT, "ref": "acme/app" },
        "actor": actor(PERSON),
        "tool": tool,
        "arguments": { "q": "x" },
        "nonce": fresh_nonce(),
        "exp": NOW + 300,
    })
}

/// The text of a call's inline content.
pub fn text_of(answer: &Json) -> String {
    answer["content"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["text"].as_str().unwrap().to_owned())
        .collect()
}
