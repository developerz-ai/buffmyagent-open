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

pub mod approvals;
pub mod clock;
pub mod exec;
pub mod fake;
pub mod kept;
pub mod npm;
pub mod procs;
pub mod uv;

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
use bma_mcphost::{Clock, Config, McpHost, Person, PoolLimits};
use bma_types::{Code, ConnectionId};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub use clock::FakeClock;
pub use exec::*;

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
    /// This world's executor clock, in Unix seconds; `set_now` moves it.
    pub exec_now: Arc<AtomicU64>,
    pub server: PathBuf,
    pub fakebin: PathBuf,
    pub scope: Scope,
    /// Approve each pin a test sends before it is sent.
    pub approves: bool,
    /// Lock digests resolved so far, by `runner package version`.
    pub locks: std::collections::HashMap<String, String>,
    pub cleanup: procs::Cleanup,
    /// The enrolment's sealed egress files' key and ledger, kept alive while the world is.
    pub egress_seal: Arc<dyn bma_egress::seal::Seal>,
}

/// Short pool numbers for tests; the spec's own are checked in `pool.rs`.
pub fn test_limits() -> PoolLimits {
    PoolLimits {
        start_timeout: Duration::from_secs(5),
        ..PoolLimits::default()
    }
}

/// Installs the enrolment MAC key `stdio.json` is sealed under, for `enrolment`.
pub fn keyed(enrolment: &std::path::Path) {
    bma_approval::file_keys::install(
        enrolment,
        Arc::new(bma_approval::sealed::MacKey::new([7; 32])),
    );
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
        let exec_now = Arc::new(AtomicU64::new(exec::NOW));
        let host = Arc::new(TestHost {
            exec: Arc::new(exec::executor(
                Arc::clone(&gate),
                Arc::clone(&handles),
                Arc::clone(&exec_now),
            )),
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
        let home = dir.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        config.person = Some(Person {
            home,
            helper: vec![dir.path().join("config"), dir.path().join("state")],
            keys: vec![dir.path().join("config")],
            ..Person::default()
        });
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
        // As the daemon does when it opens the enrolment: `stdio.json`, `local.json` and
        // `grants.json` are sealed under this key.
        keyed(&scope.dirs.enrolment);
        let egress_seal = bma_egress::seal::open_in(
            &scope.dirs.enrolment,
            bma_approval::sealed::MacKey::new([7; 32]),
        )
        .unwrap();
        seed_owner(&scope.dirs.enrolment, &egress_seal);
        let mcp = McpHost::new(&scope, Some(config));
        let mut world = Self {
            dir,
            mcp,
            host,
            gate,
            handles,
            clock,
            exec_now,
            server,
            fakebin,
            scope,
            approves: true,
            locks: std::collections::HashMap::new(),
            cleanup: procs::Cleanup::default(),
            egress_seal,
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

    /// Moves this world's executor clock to `now`, in Unix seconds.
    pub fn set_now(&self, now: u64) {
        self.exec_now.store(now, Ordering::SeqCst);
    }

    /// Sends one message.
    pub async fn send(&mut self, t: &str, body: Value) -> Result<Json, Refusal> {
        self.send_with(t, body, Cancel::never()).await
    }

    /// Starts and initializes `server` with one `hello` call, so a deadline set after this bounds
    /// a call alone, never a slow spawn.
    pub async fn warm(&mut self, server: &Value) {
        let hello = call_body(CONNECTION, server.clone(), "hello");
        self.send("mcp.call", hello).await.unwrap();
    }

    pub async fn send_with(
        &mut self,
        t: &str,
        body: Value,
        cancel: Cancel,
    ) -> Result<Json, Refusal> {
        self.approve_sent(t, &body).await;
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
        // Through the program: the trampoline `pid` is not dumpable, its links are not ours. It names
        // the program right after it started it, which can be later than the server's first answer.
        let named = |_| {
            std::thread::sleep(Duration::from_millis(10));
            procs::program_of(pid)
        };
        let program = procs::program_of(pid).or_else(|| (0..500).find_map(named));
        let program = program.expect("the trampoline names its program");
        std::fs::read_link(format!("/proc/{program}/cwd")).unwrap()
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
