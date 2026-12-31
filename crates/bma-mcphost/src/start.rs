//! One server start ([`Start`]): the warm server of the key, or install, environment, spawn and
//! `initialize` under the key's lock in the pool. A secret that expired or was revoked stops the
//! key's server first and refuses.
//!
//! A start waits for another one of its server, and for the one install at a time; its own takes
//! minutes. So it is admitted again, with everything it was admitted by ([`Start::admitted`]): when
//! its turn comes, before each command that runs its package's code, before the server starts, and
//! once more when it is up. A warm server is admitted under the lock of its slot ([`crate::slot`]).

use std::sync::Arc;
use std::time::Duration;

use bma_broker::Refusal;
use bma_capability::{BoxFuture, Cancel, Scope};
use bma_exec::message::{Actor, WireItem};
use bma_proc::{Sandbox, StopMode};
use bma_types::{Code, ConnectionId, ItemId};
use tokio::time::Instant;

use crate::command::{fresh_dir, private_dir};
use crate::host::{Inner, spent};
use crate::local::Local;
use crate::message::ServerSpec;
use crate::pin::{Pin, Runner};
use crate::pool::{Key, Register};
use crate::process::{Server, StartSpec};
use crate::reach::{self, Held, Place};
use crate::rpc::Fault;
use crate::runners::{self, Installed, docker};
use crate::secret_env::{self, EnvInput};
use crate::slot::{NoServer, Slot, Started, fingerprint};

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
    /// When its deadline is over.
    pub(crate) ends: Instant,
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
    fn admitted(&self, slot: &Slot, evictions: u64) -> Result<Held<'a>, Refusal> {
        slot.in_use()?;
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

    /// What its deadline leaves of its time.
    ///
    /// # Errors
    ///
    /// `X_HELPER_TIMEOUT`, cause `deadline`, with none left.
    fn left(&self) -> Result<Duration, Refusal> {
        let left = self.ends.saturating_duration_since(Instant::now());
        (!left.is_zero())
            .then_some(left)
            .ok_or(Fault::Timeout.into())
    }

    /// The warm server of the key, or a new one: install, environment, spawn, `initialize`.
    pub(crate) async fn server(&self) -> Result<Arc<Server>, Refusal> {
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
        let slot = &*inner.pool.slot(&key)?;
        let again = || self.admitted(slot, evictions);
        // Another start of this server may take minutes: what holds is asked after it, and matched
        // against what the server it left was really spawned with.
        let cancel = || self.cancel.clone();
        let state = slot.wait(self.ends, cancel(), slot.state.lock()).await?;
        let wanted = self.marks(&again()?);
        let start = |place, register| async move {
            let turn = async {
                let turn = slot.wait(self.ends, cancel(), inner.installs.lock());
                Ok((turn.await?, again()?))
            };
            let (turn, held) = turn.await.map_err(NoServer::NeverBegan)?;
            let ctx = inner.ctx(&held.local, &self.cancel, &self.tag);
            let installed = runners::install(&ctx, self.pin, &held.lock, &again).await;
            let installed = installed.map_err(NoServer::Failed)?;
            drop(turn);
            // Nobody waits any more for what an install outlasted. The next start finds it done.
            self.left().map_err(NoServer::NeverBegan)?;
            let server = self.begin(installed, &again, place, register).await;
            server.map_err(NoServer::Failed)
        };
        inner.pool.acquire(slot, state, wanted, start).await
    }

    /// The fingerprint of a server started as `held` says, and the mark of what is opened to it.
    fn marks(&self, held: &Held<'_>) -> ([u8; 32], [u8; 32]) {
        let allowed = held.local.allowed_mark(self.connection);
        let fingerprint = fingerprint(self.spec, self.items, allowed, held);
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
        let Installed { dir, lock } = installed;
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
            runners::check_lock(&held.lock, &lock)?;
            let launch = runners::launch(
                &inner.ctx(&held.local, &self.cancel, &self.tag),
                self.pin,
                &dir,
                &env.names,
                &slug,
            )?;
            let mut program = vec![launch.program.path().to_path_buf()];
            if self.pin.runner != Runner::Binary {
                program.push(dir);
            }
            let own = vec![cwd.path().to_path_buf(), home.clone()];
            let sandbox = if self.pin.runner == Runner::Docker {
                Sandbox::Off
            } else {
                held.sandbox(Place { program, own }).await?
            };
            // Trying the rules took a while, on a thread of its own.
            still(&again()?, &lock, &sandbox)?;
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
            let timeout = inner.config.limits.start_timeout.min(self.left()?);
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
            still(&again()?, &lock, &sandbox)
        };
        if let Err(refusal) = up.await {
            let stopped = server.stop(StopMode::Kill).await;
            inner.pool.keep_if_survived(&server, stopped);
            return Err(refusal);
        }
        Ok((server, fingerprint, allowed))
    }
}

/// Refuses what starts with the packages of `lock` once the person approves others, and what starts
/// under `sandbox` once they allow less. The next call starts it anew.
fn still(held: &Held<'_>, lock: &str, sandbox: &Sandbox) -> Result<(), Refusal> {
    runners::check_lock(&held.lock, lock)?;
    if reach::exceeds(sandbox, &held.local, held.connection) {
        return Err(Refusal::from(Code::HelperSandboxUnavailable).with_cause(reach::CHANGED));
    }
    Ok(())
}
