//! One server process: started through `bma-proc` (own session and group, environment from
//! nothing, a working directory and a `HOME` the daemon made for it), then `initialize`. Its
//! stop takes the whole group, its container if any, and its directories.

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

use crate::rpc::Rpc;
use crate::runners::Launch;
use crate::secret_env::ServerEnv;

/// The MCP revision this client speaks first.
pub const PROTOCOL_VERSION: &str = "2025-06-18";

/// The longest a stop waits for its cleanup, so an eviction stays within 5 s.
const CLEANUP: Duration = Duration::from_secs(4);

/// Releases one place of the pool exactly once.
pub struct Place(Option<Arc<AtomicUsize>>);

impl Place {
    /// Holds one place of `count`, already counted.
    #[must_use]
    pub fn held(count: Arc<AtomicUsize>) -> Self {
        Self(Some(count))
    }

    fn release(&mut self) {
        if let Some(count) = self.0.take() {
            count.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.release();
    }
}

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
    /// Projects it served, for the record.
    pub projects: Mutex<HashSet<String>>,
    container: Option<String>,
    dirs: Vec<PathBuf>,
    stopping: AtomicBool,
    place: Mutex<Place>,
    on_stop: Mutex<Option<BoxFuture<'static, ()>>>,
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
    /// The pool place this server holds.
    pub place: Place,
    /// Runs once the processes are gone (a `docker` server's `docker rm -f`).
    pub on_stop: Option<BoxFuture<'static, ()>>,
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
                // 105/12 sets the sandbox here when the connector asks for one.
                sandbox: Sandbox::Off,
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
            projects: Mutex::new(HashSet::new()),
            container: spec.launch.container,
            dirs,
            stopping: AtomicBool::new(false),
            place: Mutex::new(spec.place),
            on_stop: Mutex::new(spec.on_stop),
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
            .rpc
            .request("initialize", &params, timeout, cancel)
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

    /// True while it runs and speaks.
    #[must_use]
    pub fn alive(&self) -> bool {
        !self.stopping.load(Ordering::SeqCst) && self.child.exited().is_none() && !self.rpc.broken()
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

    /// Stops every process of its group (and anything that left it), then removes its
    /// directories. A second call reports what is still alive.
    pub async fn stop(&self, mode: StopMode) -> Stopped {
        if self.stopping.swap(true, Ordering::SeqCst) {
            return self.child.alive();
        }
        // The group is stopped before its input closes: a leader that exits on end of input
        // first would orphan, unseen, any descendant that left its session.
        let stopped = self.child.stop(mode).await;
        self.rpc.close().await;
        let on_stop = self.on_stop.lock().ok().and_then(|mut slot| slot.take());
        if let Some(cleanup) = on_stop
            && tokio::time::timeout(CLEANUP, cleanup).await.is_err()
        {
            tracing::warn!("a stdio server's cleanup did not finish in time");
        }
        if stopped.survivors == 0 {
            remove_dirs(&self.dirs);
        }
        if let Ok(mut place) = self.place.lock() {
            place.release();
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
