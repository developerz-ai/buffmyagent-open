//! [`McpHost`]: the capability of one enrolment. Its directories, all under the enrolment's
//! state directory (mode 0700):
//!
//! | Path | Holds |
//! |---|---|
//! | `cache/mcp/<runner>-<hash>[-scripts]/` | one install per pin, by content, one with install scripts apart; `ledger.json` beside them |
//! | `mcp/work/<server>/` | a server's working directory, removed at its stop |
//! | `mcp/home/<server>/` | its private `HOME` and `TMPDIR`, removed at its stop |
//! | `mcp/tmp/` | resolves and runner commands |
//! | `mcp/asked.json` | the mode each server's definition asks for, for the person to read ([`crate::asked`]) |
//! | `mcp/records/` | crash-recovery records of live servers (`bma-proc`) |

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use bma_broker::Refusal;
use bma_capability::{Cancel, KillScope, Scope, Stopped};
use bma_proc::{Ladder, OutputLimits, Records, Spawner, StopMode};
use bma_resolve::resolver::EXPIRY_SKEW_SECONDS;
use bma_types::{Code, ConnectionId};

use crate::asked::Asked;
use crate::command::{Commands, Tag};
use crate::config::Config;
use crate::ledger::Ledger;
use crate::local::Local;
use crate::message::ServerSpec;
use crate::pin::Pin;
use crate::pool::{Key, Pool};
use crate::process::Server;
use crate::runners::Ctx;

/// How often the servers that run are held against what the person allows.
const LOOK: Duration = Duration::from_secs(2);

/// The pieces of one configured enrolment.
pub(crate) struct Inner {
    pub(crate) config: Config,
    pub(crate) spawner: Spawner,
    pub(crate) pool: Pool,
    pub(crate) ledger: Ledger,
    pub(crate) cache: PathBuf,
    pub(crate) scratch: PathBuf,
    pub(crate) work: PathBuf,
    pub(crate) homes: PathBuf,
    settings: PathBuf,
    pub(crate) asked: Asked,
    pub(crate) installs: tokio::sync::Mutex<()>,
    pub(crate) commands: Commands,
    pub(crate) runners: Mutex<Vec<String>>,
    sweeping: AtomicBool,
    pub(crate) detecting: AtomicBool,
}

/// Stdio MCP server hosting for one enrolment.
pub struct McpHost {
    pub(crate) scope: Scope,
    pub(crate) inner: Option<Arc<Inner>>,
}

impl McpHost {
    /// The capability of `scope`. With no config (the binary did not call
    /// [`crate::configure`]) every message is `X_HELPER_UNSUPPORTED`.
    #[must_use]
    pub fn new(scope: &Scope, config: Option<Config>) -> Self {
        let inner = config.map(|config| {
            let base = scope.dirs.state.join("mcp");
            let spawner = Spawner::new(config.trampoline.clone())
                .with_ladder(Ladder {
                    interrupt: config.stop_grace,
                    terminate: config.stop_grace,
                    kill: Duration::from_secs(1),
                    last: Duration::from_secs(2),
                })
                .with_output(OutputLimits {
                    cap: u64::MAX,
                    line_max: 64 * 1024,
                })
                .with_records(Records::new(&base.join("records")));
            let cache = scope.dirs.state.join("cache").join("mcp");
            Arc::new(Inner {
                pool: Pool::new(config.limits, Arc::clone(&config.clock)),
                ledger: Ledger::new(cache.join("ledger.json")),
                cache,
                scratch: base.join("tmp"),
                work: base.join("work"),
                homes: base.join("home"),
                settings: scope.dirs.enrolment.clone(),
                asked: Asked::new(&scope.dirs.state),
                installs: tokio::sync::Mutex::new(()),
                commands: Commands::default(),
                runners: Mutex::new(Vec::new()),
                sweeping: AtomicBool::new(false),
                detecting: AtomicBool::new(false),
                spawner,
                config,
            })
        });
        Self {
            scope: scope.clone(),
            inner,
        }
    }

    pub(crate) fn inner(&self) -> Result<&Arc<Inner>, Refusal> {
        self.inner
            .as_ref()
            .ok_or_else(|| Refusal::from(Code::HelperUnsupported).with_cause("not_configured"))
    }

    /// Stops the servers idle for the idle period (the sweeper runs this too).
    pub async fn reap_idle(&self) -> u32 {
        match &self.inner {
            Some(inner) => inner.pool.reap_idle().await,
            None => 0,
        }
    }

    /// Every server started and not yet gone: its pid and stderr tail are for `doctor`.
    #[must_use]
    pub fn servers(&self) -> Vec<Arc<Server>> {
        self.inner
            .as_ref()
            .map(|inner| inner.pool.servers())
            .unwrap_or_default()
    }
}

/// Why a secret of `spec` is good no more at `now`, in Unix seconds.
pub(crate) fn spent(spec: &ServerSpec, now: u64) -> Option<Code> {
    let expired = |at| now.saturating_add(EXPIRY_SKEW_SECONDS) >= at;
    spec.env.iter().find_map(|entry| {
        if entry.revoked {
            Some(Code::SecretRevoked)
        } else {
            entry
                .expires_at
                .is_some_and(expired)
                .then_some(Code::SecretExpired)
        }
    })
}

impl Inner {
    pub(crate) fn ctx<'a>(&'a self, local: &'a Local, cancel: &Cancel, tag: &Tag) -> Ctx<'a> {
        Ctx {
            spawner: &self.spawner,
            config: &self.config,
            cache: &self.cache,
            scratch: &self.scratch,
            ledger: &self.ledger,
            binary_dirs: local.binary_dirs(),
            commands: &self.commands,
            cancel: cancel.clone(),
            tag: tag.clone(),
        }
    }

    /// The kill switch: the servers and the runner commands of `scope`.
    pub(crate) async fn kill(&self, scope: &KillScope) -> Stopped {
        let mut total = self.pool.kill(scope).await;
        let commands = self.commands.stop_scope(scope).await;
        total.stopped = total.stopped.saturating_add(commands.stopped);
        total.survivors = total.survivors.saturating_add(commands.survivors);
        total
    }

    /// After a list or a call: records the use, and stops a server that broke while serving it
    /// (an over-long line, a flood of requests), so nothing it holds outlives the answer.
    pub(crate) async fn release(&self, connection: ConnectionId, pin: Pin, server: &Arc<Server>) {
        self.pool.touch(&Key { connection, pin }).await;
        if server.rpc.broken() {
            let stopped = server.stop(StopMode::Kill).await;
            self.pool.keep_if_survived(server, stopped);
        }
    }

    /// Stops the server of (`connection`, `pin`) when a secret of `spec` expired or was revoked
    /// (`now`, Unix seconds; the resolver's own rule and skew), and refuses: a warm server never
    /// outlives its secrets.
    ///
    /// # Errors
    ///
    /// `X_SECRET_EXPIRED`, `X_SECRET_REVOKED`.
    pub(crate) async fn retire_spent(
        &self,
        connection: ConnectionId,
        pin: &Pin,
        spec: &ServerSpec,
        now: u64,
    ) -> Result<(), Refusal> {
        let Some(code) = spent(spec, now) else {
            return Ok(());
        };
        let key = Key {
            connection,
            pin: pin.clone(),
        };
        self.pool.retire(&key).await;
        Err(code.into())
    }

    /// Stops the servers that may do more than the person allows by now. They change their mind at the
    /// machine, and no message may come for a server that runs with what they took back.
    async fn stop_exceeding(&self) {
        let running = self.pool.servers();
        if running.is_empty() {
            return;
        }
        let Some(local) = Local::look(&self.settings) else {
            return;
        };
        // One whose program ended counts too: something it left can still run.
        let stopped = |server: &Server| server.stopping.load(Ordering::SeqCst);
        let pick = |server: &Server| !stopped(server) && server.exceeds(&local);
        if running.iter().any(|server| pick(server)) {
            tracing::warn!(
                "a server is stopped: its person allows it less than it was started with"
            );
            self.pool.stop_where(pick, |_| false, StopMode::Kill).await;
        }
    }

    pub(crate) fn sweep(self: &Arc<Self>) {
        if self.sweeping.swap(true, Ordering::SeqCst) {
            return;
        }
        let weak: Weak<Self> = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(LOOK);
            loop {
                tick.tick().await;
                let Some(inner) = weak.upgrade() else { break };
                inner.pool.reap_idle().await;
                inner.stop_exceeding().await;
                inner.pool.stop_survivors().await;
            }
        });
    }
}
