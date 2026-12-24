//! The executor of `104` on a helper, and the messages it answers: `exec`, `secret.evict`,
//! `oauth.exchange|refresh|forget`. `exec.batch` (`104/19`) and `watch.*` (`104/21`) are not
//! built: `X_HELPER_UNSUPPORTED`.
//!
//! | Part | On a helper |
//! |---|---|
//! | broker | the system's resolver, direct dials, the bundled roots ([`Net`]), `Profile::Helper` |
//! | keyring | [`VaultKeyring`]: this enrolment's vault key and the writers in `writers.json`; no version older than one opened here |
//! | `op`, `bw` | the CLIs when found in the directories the binary passes, else none |
//! | handles | [`handle_sink`]: the enrolment's `bma-handles` store (`105/10`) |
//! | gate, approvals | [`LocalGate`], [`LedgerApprovals`] over `pins.json`, `gates.json`, `consumed.redb` |
//! | owner, team switch, activity | `bma_egress::hook` (`105/18`): admit before the executor, count after |
//!
//! Two executors per enrolment share one replay record and one value cache
//! (`Executor::with_profile`): `local` may dial a private address, and is picked only for a call
//! whose dial host and row hosts the person marked local for its connection at this machine
//! (`bma_egress::LocalMarks`, [`Executors::for_request`]).
//!
//! Each has its own pools (`104/19`) and its own work in flight: a connection screened under one
//! profile is never handed to the other. A drain (`secret.evict`, `Shutdown::Evict`, the kill
//! switch) and an `exec.cancel` reach both ([`crate::exec_stop`]).
//!
//! When `exec.batch` is served, each step that runs goes through `Executor::run_entered`, so it
//! is admitted, recorded in `consumed.redb` and released exactly as a single `exec`. A
//! `resolved` step answered `needs_decision` is checked without being recorded: nothing of it
//! ran, and the app sends it again as a single `exec`, which is recorded then.
//!
//! OAuth token custody (`104/11`) is in daemon memory only (`OAuthCustody::in_memory`): token sets
//! are lost on restart and the connection signs in again. A sealed store in the private vault
//! needs the app's vault write API, not built yet.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use bma_broker::{Broker, Direct, HickoryResolve, Profile};
use bma_capability::Scope;
use bma_egress::LocalMarks;
use bma_exec::oauth::OAuthCustody;
use bma_exec::{ExecRequest, Executor, HandleSink, Parts};
use bma_resolve::{BwRegion, BwSource, Clock, HelperKeyring, Keyring, OpRegion, OpSource};
use bma_resolve::{Opened, SealedItem, Source};
use bma_types::{Code, ConnectionId, OrgId};
use bma_vault::hpke::KeyPair;

pub use crate::exec_messages::{evict, exec, exec_bytes, oauth};
use crate::gate::{LedgerApprovals, LocalGate};
use crate::net::Net;
use crate::trust::Trust;

/// A vendor CLI source, shared.
pub type SourceRef = Arc<dyn Source + Send + Sync>;

/// `op` and `bw`, when found.
pub type Sources = (Option<SourceRef>, Option<SourceRef>);

/// Unix seconds from the system clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs())
    }
}

/// The helper's keyring, owning its keys: the vault key pair and the writers on disk now.
pub struct VaultKeyring {
    vault: Arc<KeyPair>,
    trust: Arc<Trust>,
}

impl VaultKeyring {
    /// Over the enrolment's vault key and its trust files.
    #[must_use]
    pub fn new(vault: Arc<KeyPair>, trust: Arc<Trust>) -> Self {
        Self { vault, trust }
    }
}

impl Keyring for VaultKeyring {
    fn open(&self, item: &SealedItem) -> Result<Opened, Code> {
        let writers = self.trust.writers();
        let opened = HelperKeyring::new(&*self.vault, &writers).open(item)?;
        (self.trust).admit_version(item.address.item, item.address.version)?;
        Ok(opened)
    }
}

/// Where results over `inline_bytes` go: the enrolment's `bma-handles` store, the same one its
/// `handle.*` capability reads (`105/10`), opened with the person's local `settings` (the
/// capability, built after, finds this store and keeps them). `scope` needs only the
/// enrolment's directories.
///
/// # Errors
///
/// The store's directory cannot be used.
pub fn handle_sink(
    scope: &Scope,
    settings: bma_handles::Settings,
) -> Result<Arc<dyn HandleSink>, Code> {
    let store = bma_handles::open_for(scope, settings, Arc::new(bma_handles::SystemClock))?;
    Ok(store)
}

/// The vendor CLIs found in `dirs` (`op` 2.x, `bws` 1.x), each call's `HOME` under `scratch`.
#[must_use]
pub fn sources(dirs: &[PathBuf], scratch: &Path) -> Sources {
    let find = |name: &str, major| {
        let candidates: Vec<PathBuf> = dirs.iter().map(|dir| dir.join(name)).collect();
        bma_resolve::locate(&candidates, major, scratch).ok()
    };
    let op = find("op", bma_resolve::op::MAJOR)
        .and_then(|cli| OpSource::new(cli, OpRegion::default()).ok())
        .map(|source| Arc::new(source) as Arc<dyn Source + Send + Sync>);
    let bw = find("bws", bma_resolve::bw::MAJOR)
        .and_then(|cli| BwSource::new(cli, BwRegion::Us, SystemClock).ok())
        .map(|source| Arc::new(source) as Arc<dyn Source + Send + Sync>);
    (op, bw)
}

/// What one enrolment's executors are built from.
pub struct ExecSetup<'a> {
    /// The network settings.
    pub net: &'a Net,
    /// The vault key.
    pub vault: Arc<KeyPair>,
    /// The trust files.
    pub trust: Arc<Trust>,
    /// The org.
    pub org: OrgId,
    /// The helper id, carried by every handle.
    pub replica: String,
    /// `op` and `bw`, when found.
    pub sources: Sources,
    /// Where large results go.
    pub handles: Arc<dyn HandleSink>,
}

/// The two executors of one enrolment.
pub struct Executors {
    pub(crate) plain: Arc<Executor>,
    pub(crate) local: Arc<Executor>,
}

impl Executors {
    /// Builds both.
    ///
    /// # Errors
    ///
    /// `X_HOST_DNS` when the system's resolver configuration cannot be read, `X_HOST_TLS`.
    pub fn build(setup: ExecSetup<'_>) -> Result<Self, Code> {
        let clock: Arc<dyn Clock + Send + Sync> = Arc::new(SystemClock);
        let clock_for_ids = Arc::clone(&clock);
        let broker = Broker {
            resolver: Arc::new(HickoryResolve::from_system()?),
            connect: Arc::new(Direct),
            trust: setup.net.trust()?,
            profile: Profile::Helper {
                local_marked: false,
            },
        };
        let parts = Parts {
            broker,
            keyring: Arc::new(VaultKeyring::new(setup.vault, Arc::clone(&setup.trust))),
            op: setup.sources.0,
            bw: setup.sources.1,
            clock: Arc::clone(&clock),
            handles: setup.handles,
            gate: Arc::new(LocalGate::new(Arc::clone(&setup.trust), setup.org, clock)),
            approvals: Arc::new(LedgerApprovals::new(Arc::clone(&setup.trust), setup.org)),
            replica: setup.replica,
        };
        let admission = Arc::new(crate::admit::ExecIds::new(
            Arc::clone(&setup.trust),
            clock_for_ids,
        ));
        let plain = Executor::new(parts)
            .with_oauth(Arc::new(OAuthCustody::in_memory()))
            .with_admission(admission);
        let local = plain.with_profile(Profile::Helper { local_marked: true });
        Ok(Self {
            plain: Arc::new(plain),
            local: Arc::new(local),
        })
    }

    /// The executor for `request`: `local` only when the person marked its connection local
    /// here with the host it dials and every host of its row (`bma_egress::hook::local_dial`).
    #[must_use]
    pub fn for_request(&self, marks: &LocalMarks, request: &ExecRequest) -> Arc<Executor> {
        if bma_egress::hook::local_dial(marks, request) {
            Arc::clone(&self.local)
        } else {
            Arc::clone(&self.plain)
        }
    }

    /// The executor a capability gets for `connection` (`Host::executor`): `local` only when the
    /// person marked it local here with at least one host. A capability that dials through it
    /// checks the request's hosts against the mark itself (`bma-dbbridge`'s `db.probe` does).
    #[must_use]
    pub fn for_connection(&self, marks: &LocalMarks, connection: ConnectionId) -> Arc<Executor> {
        if marks.lends_local(connection) {
            Arc::clone(&self.local)
        } else {
            Arc::clone(&self.plain)
        }
    }

    /// The executor that dials public addresses only.
    #[must_use]
    pub fn plain(&self) -> &Arc<Executor> {
        &self.plain
    }

    /// Forgets every cached value of the items (both executors share the cache).
    pub fn evict(&self, items: &[bma_types::ItemId]) {
        self.plain.evict(items);
    }

    /// Forgets every cached value (the kill switch and `Exit`).
    pub fn evict_all(&self) {
        self.plain.evict_all();
    }

    /// Waits, at most `bound`, for the server-side cancels of SQL statements whose calls were
    /// dropped (both executors share them). Answers how many were not confirmed gone.
    pub async fn settle(&self, bound: std::time::Duration) -> usize {
        self.plain.settle_cancels(bound).await
    }

    /// [`Executors::settle`] for the statements of `scope` only: their call's project or run, and
    /// every untagged one (counting another scope's statement is the honest direction).
    pub async fn settle_scope(
        &self,
        bound: std::time::Duration,
        scope: &bma_capability::KillScope,
    ) -> usize {
        let within = |tag: &bma_exec::sql::CancelTag| match scope {
            _ if tag.project.is_none() => true,
            bma_capability::KillScope::All => true,
            bma_capability::KillScope::Project(project) => tag.project.as_ref() == Some(project),
            bma_capability::KillScope::Runs(runs) => {
                tag.run.as_ref().is_some_and(|run| runs.contains(run))
            }
        };
        self.plain.settle_cancels_where(bound, &within).await
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn the_store_keeps_the_local_settings_it_was_opened_with() {
        let dir = tempfile::tempdir().unwrap();
        let scope = Scope {
            org: OrgId::from_u128(7),
            org_slug: "org-7".into(),
            helper_id: "helper".into(),
            dirs: bma_capability::Dirs {
                enrolment: dir.path().join("enrolment"),
                state: dir.path().join("state"),
            },
            host: std::sync::Weak::<crate::EnrolmentCtx>::new(),
        };
        let mib = bma_handles::settings::MIB;
        let settings = bma_handles::Settings::new(120, 64 * mib, 8 * mib).unwrap();
        let _sink = handle_sink(&scope, settings).unwrap();
        // The capability's own open finds the same store, with the same bounds.
        assert_eq!(bma_handles::store_for(&scope).unwrap().settings(), settings);
    }
}
