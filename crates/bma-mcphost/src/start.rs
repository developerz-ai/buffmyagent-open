//! One server start ([`Start`]): the warm server of the key, or install, environment, spawn and
//! `initialize` under the key's lock in the pool. A secret that expired or was revoked stops the
//! key's server first and refuses.

use std::sync::Arc;

use bma_broker::{Limits, Refusal};
use bma_capability::{BoxFuture, Cancel, Scope};
use bma_exec::message::WireItem;
use bma_proc::{Sandbox, StopMode};
use bma_sandbox::Mode;
use bma_types::{Code, ConnectionId};
use sha2::{Digest, Sha256};

use crate::command::{fresh_dir, private_dir};
use crate::host::Inner;
use crate::local::{Local, LockRule};
use crate::message::ServerSpec;
use crate::pin::{Pin, Runner};
use crate::pool::Key;
use crate::process::{Server, StartSpec};
use crate::reach::{self, Held, Place};
use crate::runners::{self, docker};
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
    /// What the person allowed here, read for this message.
    pub(crate) local: &'a Local,
    /// The request's project and run, for a kill of their scope.
    pub(crate) tag: crate::command::Tag,
}

impl Start<'_> {
    /// What `local` says of this server: the lock its install must have, and what it is kept to.
    fn admitted<'a>(&'a self, local: &'a Local) -> Result<(LockRule, Held<'a>), Refusal> {
        let lock = local.admit(self.connection, self.spec, self.pin)?;
        let mode = self.spec.mode()?.max(local.mode(self.connection));
        reach::agreed(local, self.pin, mode)?;
        let held = Held {
            mode,
            config: &self.inner.config,
            local,
            enrolment: &self.scope.dirs.enrolment,
            connection: self.connection,
        };
        Ok((lock, held))
    }

    /// The warm server of the key, or a new one: install, environment, spawn, `initialize`.
    pub(crate) async fn server(&self) -> Result<Arc<Server>, Refusal> {
        crate::env::check(&self.spec.env)?;
        let inner = self.inner;
        let key = Key {
            connection: self.connection,
            pin: self.pin.clone(),
        };
        let exec = self.scope.host()?.executor(self.connection);
        inner
            .retire_spent(self.connection, self.pin, self.spec, exec.now())
            .await?;
        inner.asked.note(self.connection, self.spec.mode()?);
        let (lock, held) = self.admitted(self.local)?;
        let evictions = inner.pool.eviction_generation();
        let allowed = self.local.allowed_mark(self.connection);
        let fingerprint = fingerprint(self.spec, self.items, allowed, held.mode);
        inner.sweep();
        let server = inner
            .pool
            .acquire(&key, fingerprint, allowed, |place, register| async move {
                let dir = {
                    let _one = inner.installs.lock().await;
                    runners::install(
                        &inner.ctx(self.local, &self.cancel, &self.tag),
                        self.pin,
                        &lock,
                        &held,
                    )
                    .await?
                };
                // An install takes minutes. What the person said meanwhile counts for this start.
                let local = &Local::load(&self.scope.dirs.enrolment)?;
                let (_, held) = self.admitted(local)?;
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
                    let launch = runners::launch(
                        &inner.ctx(local, &self.cancel, &self.tag),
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
                    Ok::<_, Refusal>((env, launch, sandbox))
                }
                .await;
                let (env, launch, sandbox) = match made {
                    Ok(made) => made,
                    Err(refusal) => {
                        runners::discard(cwd.path());
                        runners::discard(&home);
                        return Err(refusal);
                    }
                };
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
                // An eviction that landed after this start began and before `register` (when a
                // stop would have reached it) missed it: stop it here.
                if inner.pool.evicted_since(evictions, &server.items) {
                    let stopped = server.stop(StopMode::Kill).await;
                    inner.pool.keep_if_survived(&server, stopped);
                    return Err(Code::SecretRevoked.into());
                }
                let timeout = inner.config.limits.start_timeout.min(self.limits.deadline);
                if let Err(refusal) = server.initialize(timeout, self.cancel.clone()).await {
                    server.stop(StopMode::Kill).await;
                    return Err(reach::ended(refusal, &sandbox));
                }
                Ok(server)
            })
            .await?;
        Ok(server)
    }
}
