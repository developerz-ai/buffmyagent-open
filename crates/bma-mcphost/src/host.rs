//! [`McpHost`]: the capability of one enrolment. Its directories, all under the enrolment's
//! state directory (mode 0700):
//!
//! | Path | Holds |
//! |---|---|
//! | `cache/mcp/<runner>-<hash>/` | one install per pin, by content; `ledger.json` beside them |
//! | `mcp/work/<server>/` | a server's working directory, removed at its stop |
//! | `mcp/home/<server>/` | its private `HOME` and `TMPDIR`, removed at its stop |
//! | `mcp/tmp/` | resolves and runner commands |
//! | `mcp/records/` | crash-recovery records of live servers (`bma-proc`) |

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use bma_broker::{Limits, Refusal};
use bma_capability::{BoxFuture, Cancel, Scope};
use bma_exec::message::WireItem;
use bma_proc::{Ladder, OutputLimits, Records, Spawner, StopMode};
use bma_types::{Code, ConnectionId};
use sha2::{Digest, Sha256};

use crate::command::{fresh_dir, private_dir};
use crate::config::Config;
use crate::ledger::Ledger;
use crate::message::ServerSpec;
use crate::pin::Pin;
use crate::pool::{Key, Pool};
use crate::process::{Server, StartSpec};
use crate::runners::{self, Ctx, docker};
use crate::secret_env::{self, EnvInput};

/// The pieces of one configured enrolment.
pub(crate) struct Inner {
    pub(crate) config: Config,
    pub(crate) spawner: Spawner,
    pub(crate) pool: Pool,
    pub(crate) ledger: Ledger,
    pub(crate) cache: PathBuf,
    pub(crate) scratch: PathBuf,
    work: PathBuf,
    homes: PathBuf,
    installs: tokio::sync::Mutex<()>,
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
                    kill: Duration::from_secs(3),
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
                installs: tokio::sync::Mutex::new(()),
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

    /// Stops the servers idle for the idle period (the sweeper runs this every minute).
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

impl Inner {
    pub(crate) fn ctx(&self) -> Ctx<'_> {
        Ctx {
            spawner: &self.spawner,
            config: &self.config,
            cache: &self.cache,
            scratch: &self.scratch,
            ledger: &self.ledger,
        }
    }

    fn sweep(self: &Arc<Self>) {
        if self.sweeping.swap(true, Ordering::SeqCst) {
            return;
        }
        let weak: Weak<Self> = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            loop {
                tick.tick().await;
                let Some(inner) = weak.upgrade() else { break };
                inner.pool.reap_idle().await;
            }
        });
    }
}

/// What tells two configurations of one key apart: the environment as declared and the item
/// versions. Literal values are hashed, never kept.
fn fingerprint(spec: &ServerSpec, items: &[WireItem]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for entry in &spec.env {
        for part in [
            Some(entry.name.as_str()),
            entry.value.as_deref(),
            entry.reference.as_deref(),
        ] {
            hash.update(part.unwrap_or("\u{0}none").as_bytes());
            hash.update([0u8]);
        }
        hash.update(
            entry
                .item
                .map(|item| item.as_u128())
                .unwrap_or(0)
                .to_be_bytes(),
        );
        hash.update([u8::from(entry.revoked)]);
        hash.update(entry.expires_at.unwrap_or(0).to_be_bytes());
    }
    for item in items {
        hash.update(item.item_id.as_u128().to_be_bytes());
        hash.update(item.version.to_be_bytes());
    }
    hash.finalize().into()
}

/// One server start, owned so the pool can run it under the key's lock.
pub(crate) struct Start<'a> {
    pub(crate) inner: &'a Arc<Inner>,
    pub(crate) scope: &'a Scope,
    pub(crate) connection: ConnectionId,
    pub(crate) pin: &'a Pin,
    pub(crate) spec: &'a ServerSpec,
    pub(crate) items: &'a [WireItem],
    pub(crate) limits: Limits,
    pub(crate) cancel: Cancel,
}

impl Start<'_> {
    /// The warm server of the key, or a new one: install, environment, spawn, `initialize`.
    pub(crate) async fn server(self) -> Result<Arc<Server>, Refusal> {
        crate::env::check(&self.spec.env)?;
        let inner = self.inner;
        let key = Key {
            connection: self.connection,
            pin: self.pin.clone(),
        };
        let exec = self.scope.host()?.executor(self.connection);
        let fingerprint = fingerprint(self.spec, self.items);
        inner.sweep();
        let server = inner
            .pool
            .acquire(&key, fingerprint, |place, register| async move {
                let dir = {
                    let _one = inner.installs.lock().await;
                    runners::install(&inner.ctx(), self.pin).await?
                };
                let cwd = fresh_dir(&inner.work, "srv")?;
                let slug = cwd
                    .path()
                    .file_name()
                    .and_then(|name| name.to_str())
                    .map(str::to_owned)
                    .ok_or(Code::HelperPathRefused)?;
                let home = inner.homes.join(&slug);
                let made = async {
                    private_dir(&home)?;
                    let input = EnvInput {
                        org: self.scope.org,
                        connector: self.connection,
                        entries: &self.spec.env,
                        items: self.items,
                    };
                    let env = secret_env::build(&exec, &inner.config, &home, &input).await?;
                    let launch = runners::launch(&inner.ctx(), self.pin, &dir, &env.names, &slug)?;
                    Ok::<_, Refusal>((env, launch))
                }
                .await;
                let (env, launch) = match made {
                    Ok(made) => made,
                    Err(refusal) => {
                        runners::discard(cwd.path());
                        runners::discard(&home);
                        return Err(refusal);
                    }
                };
                let on_stop = launch.container.clone().map(|name| {
                    let cleanup = docker::remove(
                        inner.spawner.clone(),
                        inner.config.clone(),
                        inner.scratch.clone(),
                        name,
                    );
                    Box::pin(cleanup) as BoxFuture<'static, ()>
                });
                let server = Server::spawn(
                    &inner.spawner,
                    StartSpec {
                        connection: self.connection,
                        slug,
                        cwd,
                        home,
                        env,
                        launch,
                        place,
                        on_stop,
                    },
                )?;
                register(&server);
                let timeout = inner.config.limits.start_timeout.min(self.limits.deadline);
                if let Err(refusal) = server.initialize(timeout, self.cancel.clone()).await {
                    server.stop(StopMode::Kill).await;
                    return Err(refusal);
                }
                Ok(server)
            })
            .await?;
        Ok(server)
    }
}
