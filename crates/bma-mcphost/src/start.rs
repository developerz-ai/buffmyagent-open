//! One server start ([`Start`]): the warm server of the key, or install, environment, spawn and
//! `initialize` under the key's lock in the pool. A secret that expired or was revoked stops the
//! key's server first and refuses.
//!
//! A start waits for another one of its server, and for the one install at a time; its own takes
//! minutes. So it is admitted again, with everything it was admitted by ([`Start::admitted`]): when
//! its turn comes, before each command that runs its package's code, before the server starts, and
//! once more when it is up. A warm server is admitted under the lock of its slot.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bma_broker::{Limits, Refusal};
use bma_capability::{BoxFuture, Cancel, Scope};
use bma_exec::message::{Actor, WireItem};
use bma_proc::{Sandbox, StopMode};
use bma_sandbox::Mode;
use bma_types::{Code, ConnectionId, ItemId};
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use crate::command::{fresh_dir, private_dir};
use crate::host::{Inner, spent};
use crate::local::Local;
use crate::message::ServerSpec;
use crate::pin::{Pin, Runner};
use crate::pool::{Key, NoServer, Register, Started};
use crate::process::{Server, StartSpec};
use crate::reach::{self, Held, Place};
use crate::rpc::Fault;
use crate::runners::{self, Installed, docker};
use crate::secret_env::{self, EnvInput};

/// What tells two configurations of one key apart: the environment as declared and the item
/// versions. Literal values are hashed, never kept.
fn fingerprint(spec: &ServerSpec, items: &[WireItem], allowed: [u8; 32], mode: Mode) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(mode.name());
    // An exception made or taken back counts from the next call: the warm server is another one.
    hash.update(allowed);
    for entry in &spec.env {
        for part in [
            Some(entry.name.as_str()),
            entry.value.as_deref(),
            entry.reference.as_deref(),
        ] {
            hash.update(part.unwrap_or("\u{0}none").as_bytes());
            hash.update([0u8]);
        }
        let item = entry.item.map_or(0, |item| item.as_u128());
        hash.update(item.to_be_bytes());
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
    /// Who asks.
    pub(crate) actor: &'a Actor,
    pub(crate) pin: &'a Pin,
    pub(crate) spec: &'a ServerSpec,
    pub(crate) items: &'a [WireItem],
    pub(crate) limits: Limits,
    pub(crate) cancel: Cancel,
    /// When the request expires, in Unix seconds: a call does.
    pub(crate) exp: Option<u64>,
    /// The request's project and run, for a kill of their scope.
    pub(crate) tag: crate::command::Tag,
}

impl<'a> Start<'a> {
    /// Admits this start by what holds now: its slot was not retired by a stop or the kill switch, the
    /// request was not stopped and has not expired, who asks may, its secrets are good, the person
    /// approved the pin and its lock, and this machine keeps it as close as it is to be kept.
    /// `evictions` is how many there had been when the start began.
    ///
    /// # Errors
    ///
    /// The refusal of the first that no longer holds.
    fn admitted(&self, retired: &AtomicBool, evictions: u64) -> Result<Held<'a>, Refusal> {
        if retired.load(Ordering::SeqCst) {
            return Err(Refusal::from(Code::HelperTimeout).with_cause("stopped"));
        }
        if self.cancel.is_cancelled() {
            return Err(Refusal::from(Code::HelperTimeout).with_cause("cancelled"));
        }
        let now = self.scope.host()?.executor(self.connection).now();
        if self.exp.is_some_and(|exp| exp <= now) {
            return Err(Code::BrokerRequestExpired.into());
        }
        crate::owner::admit(self.scope, self.actor, self.connection, &self.spec.env)?;
        if let Some(code) = spent(self.spec, now) {
            return Err(code.into());
        }
        let items: Vec<ItemId> = self
            .spec
            .env
            .iter()
            .filter_map(|entry| entry.item)
            .collect();
        if self.inner.pool.evicted_since(evictions, &items) {
            return Err(Code::SecretRevoked.into());
        }
        let local = Local::load(&self.scope.dirs.enrolment)?;
        let lock = local.admit(self.connection, self.spec, self.pin)?;
        let asks = self.spec.mode()?;
        self.inner.asked.note(&local, self.connection, asks);
        let mode = asks.max(local.mode(self.connection));
        reach::agreed(&local, self.pin, mode)?;
        Ok(Held {
            mode,
            lock,
            local,
            config: &self.inner.config,
            enrolment: &self.scope.dirs.enrolment,
            connection: self.connection,
        })
    }

    /// Waits for `turn` as long as the request stands: a cancel ends that, and its deadline, `ends`.
    async fn wait<T>(&self, ends: Instant, turn: impl Future<Output = T>) -> Result<T, Refusal> {
        let mut cancel = self.cancel.clone();
        tokio::select! {
            turn = tokio::time::timeout_at(ends, turn) => turn.map_err(|_| Fault::Timeout.into()),
            () = cancel.cancelled() => Err(Fault::Cancelled.into()),
        }
    }

    /// The warm server of the key, or a new one: install, environment, spawn, `initialize`.
    pub(crate) async fn server(&self) -> Result<Arc<Server>, Refusal> {
        let ends = Instant::now() + self.limits.deadline;
        crate::env::check(&self.spec.env)?;
        let inner = self.inner;
        let key = Key {
            connection: self.connection,
            pin: self.pin.clone(),
        };
        let now = self.scope.host()?.executor(self.connection).now();
        inner
            .retire_spent(self.connection, self.pin, self.spec, now)
            .await?;
        let evictions = inner.pool.eviction_generation();
        inner.sweep();
        let slot = inner.pool.slot(&key)?;
        let again = || self.admitted(&slot.retired, evictions);
        // Another start of this server may take minutes: what holds is asked after it, and matched
        // against what the server it left was really spawned with.
        let state = self.wait(ends, slot.state.lock()).await?;
        let wanted = self.marks(&again()?);
        let start = |place, register| async move {
            let turn = async {
                let turn = self.wait(ends, inner.installs.lock()).await?;
                Ok((turn, again()?))
            };
            let (turn, held) = turn.await.map_err(NoServer::NeverBegan)?;
            let server = async {
                let ctx = inner.ctx(&held.local, &self.cancel, &self.tag);
                let installed = runners::install(&ctx, self.pin, &held.lock, &again).await?;
                drop(turn);
                self.begin(installed, &again, place, register).await
            };
            server.await.map_err(NoServer::Failed)
        };
        inner.pool.acquire(&slot, state, wanted, start).await
    }

    /// The fingerprint of a server started as `held` says, and the mark of what is opened to it.
    fn marks(&self, held: &Held<'_>) -> ([u8; 32], [u8; 32]) {
        let allowed = held.local.allowed_mark(self.connection);
        let fingerprint = fingerprint(self.spec, self.items, allowed, held.mode);
        (fingerprint, allowed)
    }

    /// Starts the `installed` server: environment, rules, spawn, `initialize`.
    async fn begin(
        &self,
        installed: Installed,
        again: &reach::Again<'a>,
        place: crate::place::Place,
        register: Register,
    ) -> Result<Started, Refusal> {
        let inner = self.inner;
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
            let exec = self.scope.host()?.executor(self.connection);
            let env = secret_env::build(&exec, &inner.config, &home, &input).await?;
            let held = again()?;
            runners::check_lock(&held.lock, &installed.lock)?;
            let launch = runners::launch(
                &inner.ctx(&held.local, &self.cancel, &self.tag),
                self.pin,
                &installed.dir,
                &env.names,
                &slug,
            )?;
            let mut program = vec![launch.program.path().to_path_buf()];
            if self.pin.runner != Runner::Binary {
                program.push(installed.dir);
            }
            let own = vec![cwd.path().to_path_buf(), home.clone()];
            let sandbox = if self.pin.runner == Runner::Docker {
                Sandbox::Off
            } else {
                held.sandbox(Place { program, own }).await?
            };
            // Trying the rules took a while, on a thread of its own.
            still(&again()?, &sandbox)?;
            Ok::<_, Refusal>((env, launch, sandbox, self.marks(&held)))
        }
        .await;
        let (env, launch, sandbox, (fingerprint, allowed)) = made.inspect_err(|_| {
            runners::discard(cwd.path());
            runners::discard(&home);
        })?;
        let on_stop = launch.container.clone().map(|name| {
            let (spawner, config) = (inner.spawner.clone(), inner.config.clone());
            let scratch = inner.scratch.clone();
            let cleanup: crate::process::Cleanup = Arc::new(move || {
                let removed = docker::remove(
                    spawner.clone(),
                    config.clone(),
                    scratch.clone(),
                    name.clone(),
                );
                Box::pin(removed) as BoxFuture<'static, bool>
            });
            cleanup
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
                sandbox: sandbox.clone(),
                place,
                on_stop,
            },
        )?;
        register(&server);
        let up = async {
            // An eviction or a stop that landed before `register` missed this server.
            again()?;
            let timeout = inner.config.limits.start_timeout.min(self.limits.deadline);
            let ready = server.initialize(timeout, self.cancel.clone()).await;
            ready.map_err(|refusal| {
                // The sweeper stops one that may do too much by now: no fault of its own.
                let local = Local::look(&self.scope.dirs.enrolment);
                if local.is_some_and(|local| server.exceeds(&local)) {
                    refusal.with_cause(reach::CHANGED)
                } else {
                    reach::ended(refusal, &sandbox)
                }
            })?;
            still(&again()?, &sandbox)
        };
        if let Err(refusal) = up.await {
            let stopped = server.stop(StopMode::Kill).await;
            inner.pool.keep_if_survived(&server, stopped);
            return Err(refusal);
        }
        Ok((server, fingerprint, allowed))
    }
}

/// Refuses what starts under `sandbox` once the person allows less. The next call starts it anew.
fn still(held: &Held<'_>, sandbox: &Sandbox) -> Result<(), Refusal> {
    if reach::exceeds(sandbox, &held.local, held.connection) {
        return Err(Refusal::from(Code::HelperSandboxUnavailable).with_cause(reach::CHANGED));
    }
    Ok(())
}
