//! [`EnrolmentCtx`]: everything of one org on this machine. Its keys, trust files, executors,
//! capabilities, transfers, pause, requests in flight, token and tunnel belong to it alone:
//! nothing is shared between two enrolments, and no map is keyed by something the cloud names,
//! so an org never reaches another org's state (Q17). The slug and the org come from the sealed
//! `enrolment.json`, never from a frame.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

use bma_capability::{BoxFuture, Built, Dirs, Host, Scope, Shutdown, Stopped, build_all};
use bma_egress::LocalMarks;
use bma_exec::Executor;
use bma_pairing::IdentityKey;
use bma_proto::{Drops, Policy};
use bma_resolve::Clock;
use bma_tunnel::TunnelHandle;
use bma_types::{Code, ConnectionId, OrgId};
use bma_vault::hpke::KeyPair;

use crate::exec::{ExecSetup, Executors, SystemClock, handle_sink, sources};
use crate::flight::InFlight;
use crate::hello::Link;
use crate::install::open_keys;
use crate::keystore::KeyStore;
use crate::net::Net;
use crate::rest::Rest;
use crate::state::Layout;
use crate::tokens::{HelperTokens, RestMint};
use crate::transfer::Transfers;
use crate::trust::Trust;

pub use crate::stop::{REQUESTS_GONE, STATEMENTS_GONE};

/// What every enrolment of one daemon is opened with.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// The network settings.
    pub net: Net,
    /// Directories searched for `op` and `bws`.
    pub cli_dirs: Vec<PathBuf>,
    /// The result handle store's local bounds (`105/10`: life, bytes per enrolment and handle).
    pub handles: bma_handles::Settings,
    /// Debug builds only, for the end-to-end tests that read the daemon's `/proc` entries: skip
    /// `PR_SET_DUMPABLE` 0. A release build has no such field.
    #[cfg(debug_assertions)]
    pub keep_dumpable: bool,
}

/// One enrolment, live.
pub struct EnrolmentCtx {
    /// The org.
    pub org: OrgId,
    /// Its slug, the directory name.
    pub slug: String,
    /// This helper's id in that org.
    pub helper_id: String,
    /// The app origin it enrolled with.
    pub origin: String,
    /// Its directories.
    pub dirs: Dirs,
    pub(crate) identity: Arc<IdentityKey>,
    pub(crate) vault: Arc<KeyPair>,
    pub(crate) trust: Arc<Trust>,
    pub(crate) executors: Executors,
    pub(crate) capabilities: OnceLock<Vec<Built>>,
    scope: OnceLock<Scope>,
    pub(crate) transfers: Transfers,
    pub(crate) flight: InFlight,
    pub(crate) policy: Mutex<Policy>,
    pub(crate) drops: Drops,
    pub(crate) tunnel: OnceLock<TunnelHandle>,
    pub(crate) tokens: Arc<HelperTokens>,
    pub(crate) rest: Rest,
    pub(crate) link: Link,
    paused: crate::paused::Paused,
}

impl EnrolmentCtx {
    /// Opens the enrolment of `slug`: checks its directories, reads its keys from `store`,
    /// verifies `enrolment.json`, builds its executors and capabilities. Blocks.
    ///
    /// # Errors
    ///
    /// `X_HELPER_ENROLMENT_INVALID` for a directory open to others, a missing key, a file that
    /// fails its MAC or names another slug; `X_HELPER_KEYSTORE_UNAVAILABLE`; a capability's own.
    pub fn open(
        layout: &Layout,
        slug: &str,
        store: &dyn KeyStore,
        options: &Options,
    ) -> Result<Arc<Self>, Code> {
        let (dirs, keys) = open_keys(layout, slug, store)?;
        // The capabilities' own sealed files (`stdio.json`) are sealed under the same key.
        bma_approval::file_keys::install(&dirs.enrolment, Arc::new(keys.filemac.clone()));
        let trust = Arc::new(Trust::open(&dirs.enrolment, keys.filemac)?);
        // The sealed marks and grants of this enrolment are read with these keys.
        let seal: Arc<dyn bma_egress::seal::Seal> = trust.clone();
        bma_egress::seal::register(&dirs.enrolment, &seal);
        trust.purge(SystemClock.now());
        let record = trust.record()?;
        let org: OrgId = record
            .org
            .parse()
            .map_err(|_| Code::HelperEnrolmentInvalid)?;
        if record.org_slug != slug || record.helper_id.is_empty() {
            return Err(Code::HelperEnrolmentInvalid);
        }
        let vault = Arc::new(keys.vault);
        let identity = Arc::new(keys.identity);
        // The store is found by the enrolment's directories alone; its capability, built below
        // with the full scope, reads the same one.
        let handles = handle_sink(
            &Scope {
                org,
                org_slug: record.org_slug.clone(),
                helper_id: record.helper_id.clone(),
                dirs: dirs.clone(),
                host: std::sync::Weak::<Self>::new(),
            },
            options.handles,
        )?;
        let executors = Executors::build(ExecSetup {
            handles,
            net: &options.net,
            vault: Arc::clone(&vault),
            trust: Arc::clone(&trust),
            org,
            replica: record.helper_id.clone(),
            sources: sources(&options.cli_dirs, &dirs.state),
        })?;
        let rest = Rest::new(&record.origin, &options.net)?;
        let clock = Arc::new(SystemClock);
        let tokens = Arc::new(HelperTokens::new(
            Arc::new(RestMint {
                rest: rest.clone(),
                identity: Arc::clone(&identity),
                helper_id: record.helper_id.clone(),
                clock: clock.clone(),
            }),
            clock,
        ));
        let paused = crate::paused::Paused::read(&dirs.state);
        let ctx = Arc::new(Self {
            org,
            slug: record.org_slug.clone(),
            helper_id: record.helper_id.clone(),
            origin: record.origin.clone(),
            dirs: dirs.clone(),
            identity,
            vault,
            trust,
            executors,
            capabilities: OnceLock::new(),
            scope: OnceLock::new(),
            transfers: Transfers::default(),
            flight: InFlight::default(),
            policy: Mutex::new(Policy::default()),
            drops: Drops::default(),
            tunnel: OnceLock::new(),
            tokens,
            rest,
            link: Link::default(),
            paused,
        });
        let weak = Arc::downgrade(&ctx);
        let scope = Scope {
            org,
            org_slug: record.org_slug,
            helper_id: record.helper_id,
            dirs,
            host: weak,
        };
        let built = build_all(&scope)?;
        let _ = ctx.capabilities.set(built);
        let _ = ctx.scope.set(scope);
        Ok(ctx)
    }

    /// The capabilities built for this enrolment.
    #[must_use]
    pub fn capabilities(&self) -> &[Built] {
        self.capabilities.get().map_or(&[], Vec::as_slice)
    }

    /// The scope every capability of this enrolment was built with.
    #[must_use]
    pub fn scope(&self) -> Option<&Scope> {
        self.scope.get()
    }

    /// The trust files.
    #[must_use]
    pub fn trust(&self) -> &Trust {
        &self.trust
    }

    /// The vault key, for opening what is sealed to this helper ([`crate::sealed`]).
    #[must_use]
    pub fn vault(&self) -> &KeyPair {
        &self.vault
    }

    /// The identity key, for signed REST calls.
    #[must_use]
    pub fn identity(&self) -> &IdentityKey {
        &self.identity
    }

    /// The REST client of this enrolment's app.
    #[must_use]
    pub fn rest(&self) -> &Rest {
        &self.rest
    }

    /// The token cache.
    #[must_use]
    pub fn tokens(&self) -> &Arc<HelperTokens> {
        &self.tokens
    }

    /// From now on every request is answered `X_HELPER_OFFLINE` before admission: the daemon is
    /// shutting down and drains what is already running.
    pub fn begin_stopping(&self) {
        self.flight.stop_admitting();
    }

    /// The daemon is shutting down.
    #[must_use]
    pub fn is_stopping(&self) -> bool {
        self.flight.is_stopping()
    }

    /// Requests in flight now.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.flight.count()
    }

    /// The tunnel, once connected.
    #[must_use]
    pub fn tunnel(&self) -> Option<&TunnelHandle> {
        self.tunnel.get()
    }

    /// The executors of this enrolment.
    #[must_use]
    pub fn executors(&self) -> &Executors {
        &self.executors
    }
}

impl EnrolmentCtx {
    /// This org's entries, narrowed to `items` when there are any.
    pub(crate) fn drain_scope(&self, items: Vec<bma_types::ItemId>) -> bma_broker::pool::DrainScope {
        bma_broker::pool::DrainScope {
            org: Some(self.org),
            connection: None,
            items,
        }
    }
}

impl Host for EnrolmentCtx {
    fn executor(&self, connection: ConnectionId) -> Arc<Executor> {
        let marks = LocalMarks::load(&self.dirs.enrolment);
        self.executors.for_connection(&marks, connection)
    }

    /// See [`crate::stop`].
    fn stop<'a>(&'a self, reason: &'a Shutdown) -> BoxFuture<'a, Vec<(&'static str, Stopped)>> {
        Box::pin(crate::stop::stop(self, reason))
    }

    fn paused(&self) -> Option<String> {
        self.paused.get()
    }

    /// Stores the pause (it survives a restart) and, when it changed, tells the cloud at once
    /// with a `status` frame. Blocks on the disk: the kill switch uses [`Host::pause_now`].
    fn set_paused(&self, next: Option<String>) -> Result<(), Code> {
        if self.paused.store(next)? {
            crate::hello::send_status(self);
        }
        Ok(())
    }

    /// The pause in memory at once (later requests answer paused from now on), the file on the
    /// blocking pool: the caller's thread never waits on the disk ([`crate::paused`]).
    fn pause_now<'a>(&'a self, next: Option<String>) -> BoxFuture<'a, Result<(), Code>> {
        let (changed, stored) = match self.paused.set_now(next) {
            Ok(set) => set,
            Err(code) => return Box::pin(async move { Err(code) }),
        };
        if changed {
            crate::hello::send_status(self);
        }
        Box::pin(async move { stored.await.unwrap_or(Err(Code::HelperBusy)) })
    }
}
