//! One server process: started through `bma-proc` (own session and group, environment from
//! nothing, a working directory and a `HOME` the daemon made for it), then `initialize`. Its
//! stop takes the whole group, its container if any, and its directories.
//!
//! A stop counts by the kernel, never by belief: a container `docker rm -f` did not confirm gone
//! is a survivor. A second stop waits for the first, then kills what is left and says what is
//! still alive. The pool place is released only once nothing survives.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bma_broker::Refusal;
use bma_capability::{BoxFuture, Cancel, Stopped};
use bma_proc::{Child, CommandSpec, Sandbox, Spawner, Stdin, StopMode, WorkDir};
use bma_types::{Code, ConnectionId, ItemId};
use serde_json::{Value, json};

use crate::local::Local;
use crate::place::Place;
use crate::reach;
use crate::rpc::Rpc;
use crate::runners::Launch;
use crate::secret_env::ServerEnv;

/// The MCP revision this client speaks first.
pub const PROTOCOL_VERSION: &str = "2025-06-18";

/// How often the server program is looked at while a call waits for its answer.
const PROGRAM_POLL: Duration = Duration::from_millis(250);

/// How long the last lines of a program that ended have to be read before its calls end.
const LAST_LINES: Duration = Duration::from_millis(500);

/// The longest a stop waits for its cleanup, so an eviction stays within 5 s.
const CLEANUP: Duration = Duration::from_secs(4);

/// Removes a `docker` server's container; `true` once it is confirmed gone. Called again by a
/// later stop while it is not.
pub type Cleanup = Arc<dyn Fn() -> BoxFuture<'static, bool> + Send + Sync>;

/// A running server.
pub struct Server {
    /// The connection it serves.
    pub connection: ConnectionId,
    child: Child,
    /// Its JSON-RPC session.
    pub rpc: Arc<Rpc>,
    /// The sealed items in its environment.
    pub items: Vec<ItemId>,
    /// Calls in flight: an idle stop skips a busy server.
    pub in_flight: AtomicUsize,
    /// Projects and runs it served: a project or run kill stops it.
    served: Mutex<(HashSet<String>, HashSet<String>)>,
    container: Option<String>,
    sandbox: Sandbox,
    dirs: Vec<PathBuf>,
    stopping: AtomicBool,
    stop_one: tokio::sync::Mutex<()>,
    container_gone: AtomicBool,
    place: Mutex<Place>,
    on_stop: Option<Cleanup>,
}

/// What a start needs besides the launch.
pub struct StartSpec {
    /// The connection.
    pub connection: ConnectionId,
    /// The run name (a slug).
    pub slug: String,
    /// The working directory, made for this server.
    pub cwd: WorkDir,
    /// The private `HOME`, made for this server.
    pub home: PathBuf,
    /// The environment.
    pub env: ServerEnv,
    /// What to execute.
    pub launch: Launch,
    /// What it may reach ([`crate::reach`]).
    pub sandbox: Sandbox,
    /// The pool place this server holds.
    pub place: Place,
    /// Runs once the processes are gone (a `docker` server's `docker rm -f`).
    pub on_stop: Option<Cleanup>,
}

impl Server {
    /// Starts the process. Nothing is written to it yet.
    ///
    /// # Errors
    ///
    /// The spawn's refusal; the directories are removed.
    pub fn spawn(spawner: &Spawner, spec: StartSpec) -> Result<Arc<Self>, Refusal> {
        let dirs = vec![spec.cwd.path().to_path_buf(), spec.home.clone()];
        let spawned = spawner.spawn(
            &spec.slug,
            CommandSpec {
                program: spec.launch.program,
                args: spec.launch.args,
                env: spec.env.env,
                cwd: spec.cwd,
                stdin: Stdin::Piped,
                sandbox: spec.sandbox.clone(),
                proxy: None,
                // Scrubbed on the raw pipes, flushed at each newline (see `rpc`).
                redact: spec.env.needles,
            },
        );
        let child = match spawned {
            Ok(child) => child,
            Err(code) => {
                remove_dirs(&dirs);
                return Err(code.into());
            }
        };
        let (Some(stdin), Some(lines)) = (child.take_stdin(), child.lines()) else {
            drop(child);
            remove_dirs(&dirs);
            return Err(Code::HelperUnsupported.into());
        };
        let rpc = Rpc::new(stdin);
        tokio::spawn(Arc::clone(&rpc).read(lines));
        Ok(Arc::new(Self {
            connection: spec.connection,
            child,
            rpc,
            items: spec.env.items,
            in_flight: AtomicUsize::new(0),
            served: Mutex::new((HashSet::new(), HashSet::new())),
            container_gone: AtomicBool::new(spec.launch.container.is_none()),
            container: spec.launch.container,
            sandbox: spec.sandbox,
            dirs,
            stopping: AtomicBool::new(false),
            stop_one: tokio::sync::Mutex::new(()),
            place: Mutex::new(spec.place),
            on_stop: spec.on_stop,
        }))
    }

    /// `initialize`, then `notifications/initialized`, within `timeout`.
    ///
    /// # Errors
    ///
    /// `X_HELPER_TIMEOUT` with cause `start` when it does not answer in time, or the server's
    /// error or fault.
    pub async fn initialize(&self, timeout: Duration, cancel: Cancel) -> Result<(), Refusal> {
        let params = json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": { "name": "buffmyagent-helper", "version": env!("CARGO_PKG_VERSION") },
        });
        let reply = self
            .while_running(self.rpc.request("initialize", &params, timeout, cancel))
            .await
            .map_err(|fault| match fault {
                crate::rpc::Fault::Timeout => {
                    Refusal::from(Code::HelperTimeout).with_cause("start")
                }
                other => other.into(),
            })?;
        match reply {
            Ok(Value::Object(_)) => {}
            _ => return Err(Refusal::from(Code::HostUnreachable).with_cause("initialize")),
        }
        self.rpc
            .notify("notifications/initialized", &json!({}))
            .await
            .map_err(Refusal::from)
    }

    /// True while it runs and speaks. The server program itself must run: a process it left
    /// behind (which keeps the run, and maybe its stdout, open) does not keep it alive.
    #[must_use]
    pub fn alive(&self) -> bool {
        !self.stopping.load(Ordering::SeqCst) && self.child.program_running() && !self.rpc.broken()
    }

    /// It was not stopped yet, and may do more than the person allows it by now. One whose program
    /// ended counts too: something it left can still run.
    #[must_use]
    pub fn exceeds(&self, local: &Local) -> bool {
        !self.stopping.load(Ordering::SeqCst)
            && reach::exceeds(&self.sandbox, local, self.connection)
    }

    /// Runs `work`, which waits on this server, and ends every call in flight once the server
    /// program itself is gone: a process it left may hold its output open, so the reader alone
    /// would see no end before the call's deadline.
    pub async fn while_running<T>(&self, work: impl Future<Output = T>) -> T {
        let gone = async {
            while self.child.program_running() {
                tokio::time::sleep(PROGRAM_POLL).await;
            }
            // What it printed before it ended may still be on its way.
            tokio::time::sleep(LAST_LINES).await;
            self.rpc.fail_all(crate::rpc::Fault::Exited);
            std::future::pending::<T>().await
        };
        tokio::select! {
            done = work => done,
            never = gone => never,
        }
    }

    /// The leader's pid, for tests and `doctor`.
    #[must_use]
    pub fn pid(&self) -> i32 {
        self.child.pid()
    }

    /// The last 64 KiB of its standard error, for `doctor`.
    #[must_use]
    pub fn stderr_tail(&self) -> Vec<u8> {
        self.rpc
            .stderr
            .lock()
            .map(|ring| ring.snapshot())
            .unwrap_or_default()
    }

    /// Its container's name, for a `docker` server.
    #[must_use]
    pub fn container(&self) -> Option<&str> {
        self.container.as_deref()
    }

    /// Records that it served `project` (and `run`, when the call was in one).
    pub fn served(&self, project: &str, run: Option<&str>) {
        if let Ok(mut served) = self.served.lock() {
            served.0.insert(project.to_owned());
            if let Some(run) = run {
                served.1.insert(run.to_owned());
            }
        }
    }

    /// It served `project`.
    #[must_use]
    pub fn served_project(&self, project: &str) -> bool {
        self.served.lock().is_ok_and(|s| s.0.contains(project))
    }

    /// It served one of `runs`.
    #[must_use]
    pub fn served_run(&self, runs: &[String]) -> bool {
        self.served
            .lock()
            .is_ok_and(|s| runs.iter().any(|run| s.1.contains(run)))
    }

    /// Stops every process of its group (and anything that left it), its container, then removes
    /// its directories and frees its pool place once nothing survives. A second call waits for
    /// the first, kills whatever is left, and reports what the kernel (and `docker`) still show.
    pub async fn stop(&self, mode: StopMode) -> Stopped {
        let _one = self.stop_one.lock().await;
        let mut stopped = if self.stopping.swap(true, Ordering::SeqCst) {
            let left = self.child.alive();
            if left.survivors == 0 {
                Stopped::default()
            } else {
                self.child.stop(StopMode::Kill).await
            }
        } else {
            // The group is stopped before its input closes: a leader that exits on end of input
            // first would orphan, unseen, any descendant that left its session.
            let stopped = self.child.stop(mode).await;
            self.rpc.close().await;
            stopped
        };
        if !self.container_gone.load(Ordering::SeqCst)
            && let Some(cleanup) = &self.on_stop
        {
            match tokio::time::timeout(CLEANUP, cleanup()).await {
                Ok(true) => self.container_gone.store(true, Ordering::SeqCst),
                _ => tracing::warn!("a stdio server's container is not confirmed gone"),
            }
        }
        if !self.container_gone.load(Ordering::SeqCst) {
            stopped.survivors = stopped.survivors.saturating_add(1);
        }
        if stopped.survivors == 0 {
            remove_dirs(&self.dirs);
            if let Ok(mut place) = self.place.lock() {
                place.release();
            }
        }
        stopped
    }
}

fn remove_dirs(dirs: &[PathBuf]) {
    for dir in dirs {
        if dir.exists() && std::fs::remove_dir_all(dir).is_err() {
            tracing::warn!("a stdio server's directory could not be removed");
        }
    }
}
