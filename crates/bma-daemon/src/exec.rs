//! The executor of `104` on a helper, and the messages it answers: `exec`, `secret.evict`,
//! `oauth.exchange|refresh|forget`. `exec.batch` (`104/19`) and `watch.*` (`104/21`) are not
//! built: `X_HELPER_UNSUPPORTED`.
//!
//! | Part | On a helper |
//! |---|---|
//! | broker | the system's resolver, direct dials, the bundled roots ([`Net`]), `Profile::Helper` |
//! | keyring | [`VaultKeyring`]: this enrolment's vault key and the writers in `writers.json` |
//! | `op`, `bw` | the CLIs when found in the directories the binary passes, else none |
//! | handles | [`handle_sink`]: in memory until `105/10` (one line to change) |
//! | gate, approvals | [`LocalGate`], [`LedgerApprovals`] over `pins.json`, `gates.json`, `consumed.redb` |
//!
//! Two executors per enrolment share one replay record and one value cache
//! (`Executor::with_profile`): `local` may dial a private address, and is picked only for a
//! connection the person marked local at this machine (`bma_egress::LocalMarks`).
//!
//! Each has its own pools (`104/19`) and its own work in flight: a connection screened under one
//! profile is never handed to the other. A drain (`secret.evict`, `Shutdown::Evict`, the kill
//! switch) and an `exec.cancel` reach both ([`Executors::drain`], [`Executors::cancel`]).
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

use bma_broker::pool::DrainScope;
use bma_broker::{Broker, Direct, HickoryResolve, Profile, Refusal};
use bma_capability::Json;
use bma_egress::LocalMarks;
use bma_exec::oauth::OAuthCustody;
use bma_exec::pools::DrainReport;
use bma_exec::work::Cancel;
use bma_exec::{ExecResult, Executor, HandleSink, MemoryHandles, Parts};
use bma_proto::messages::{ExecXfer, SecretEvict};
use bma_resolve::{BwRegion, BwSource, Clock, HelperKeyring, Keyring, OpRegion, OpSource};
use bma_resolve::{SealedItem, Source};
use bma_types::{Code, ConnectionId, OrgId};
use bma_vault::ItemKey;
use bma_vault::hpke::KeyPair;
use serde_json::Value;

use crate::gate::{LedgerApprovals, LocalGate};
use crate::net::Net;
use crate::transfer::Transfers;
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

impl Keyring for VaultKeyring {
    fn item_key(&self, item: &SealedItem) -> Result<ItemKey, Code> {
        let writers = self.trust.writers();
        HelperKeyring::new(&*self.vault, &writers).item_key(item)
    }
}

/// Where results over `inline_bytes` go. Slice `105/10` replaces this line with `bma-handles`.
#[must_use]
pub fn handle_sink() -> Arc<dyn HandleSink> {
    Arc::new(MemoryHandles::new())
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
}

/// The two executors of one enrolment.
pub struct Executors {
    plain: Arc<Executor>,
    local: Arc<Executor>,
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
            keyring: Arc::new(VaultKeyring {
                vault: setup.vault,
                trust: Arc::clone(&setup.trust),
            }),
            op: setup.sources.0,
            bw: setup.sources.1,
            clock: Arc::clone(&clock),
            handles: handle_sink(),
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

    /// The executor for `connection`: `local` only when the person marked it local here.
    #[must_use]
    pub fn for_connection(&self, marks: &LocalMarks, connection: ConnectionId) -> Arc<Executor> {
        if marks.is_marked(connection) {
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

    /// Drains `scope` on both executors at once: idle pooled entries close now, busy ones on
    /// release, and calls in scope still running after the hard stop (5 s) are stopped.
    pub async fn drain(&self, scope: &DrainScope) -> DrainReport {
        let (plain, local) = tokio::join!(self.plain.drain(scope), self.local.drain(scope));
        DrainReport {
            in_use: plain.in_use + local.in_use,
            stopped: plain.stopped + local.stopped,
        }
    }

    /// Stops one actor's or grant's queued and running calls on both executors. Answers how many.
    ///
    /// # Errors
    ///
    /// `X_BROKER_REQUEST_INVALID` for a cancel without exactly one of `actor` and `grant`.
    pub fn cancel(&self, cancel: &Cancel) -> Result<usize, Refusal> {
        Ok(self.plain.cancel(cancel)? + self.local.cancel(cancel)?)
    }
}

fn refusal(code: Code) -> Refusal {
    Refusal::from(code)
}

/// The bytes of an `exec` body: the transfer it names, or the body itself.
///
/// # Errors
///
/// The transfer is unknown, idle or incomplete.
pub fn exec_bytes(body: Json, transfers: &Transfers) -> Result<Vec<u8>, Refusal> {
    if body.contains_key("xfer") {
        let xfer: ExecXfer = serde_json::from_value(Value::Object(body))
            .map_err(|_| refusal(Code::BrokerRequestInvalid))?;
        return transfers.take(&xfer.xfer).map_err(refusal);
    }
    serde_json::to_vec(&Value::Object(body)).map_err(|_| refusal(Code::BrokerRequestInvalid))
}

/// Runs one `exec` for enrolment `org`, on the executor its connection's mark picks.
pub async fn exec(
    executors: &Executors,
    marks_dir: &Path,
    org: OrgId,
    bytes: Vec<u8>,
) -> ExecResult {
    let request = match bma_exec::parse(&bytes) {
        Ok(request) => request,
        Err((id, refusal)) => return ExecResult::refusal(&id, &refusal),
    };
    drop(bytes);
    // A request for another org is refused before any secret is opened: nothing of one org is
    // reachable from another's tunnel.
    if request.org != org {
        let refused = Refusal::from(Code::BrokerRequestInvalid).with_cause("org");
        return ExecResult::refusal(&request.id, &refused);
    }
    // Before anything is written: an `exp` past the ceiling (the admission hook checks it again
    // for calls that capabilities run).
    if let Err(refused) = crate::admit::exp_within_ceiling(request.exp, SystemClock.now()) {
        return ExecResult::refusal(&request.id, &refused);
    }
    let marks = LocalMarks::load(marks_dir);
    let executor = executors.for_connection(&marks, request.connection.id);
    executor.run(request).await
}

/// `secret.evict`: forget the items' values now.
///
/// # Errors
///
/// A body that is not `{ item_ids }`.
pub fn evict(executors: &Executors, body: Json) -> Result<Vec<bma_types::ItemId>, Refusal> {
    let evict: SecretEvict = serde_json::from_value(Value::Object(body))
        .map_err(|_| refusal(Code::BrokerRequestInvalid))?;
    executors.evict(&evict.item_ids);
    Ok(evict.item_ids)
}

/// `exec.cancel` of enrolment `org`: `{ org, actor | grant }`, answered `{ cancelled }`.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID`: a body that is not a cancel, or one for another org (nothing of
/// one org is reachable from another's tunnel).
pub fn cancel(executors: &Executors, org: OrgId, body: Json) -> Result<Json, Refusal> {
    let cancel: Cancel = serde_json::from_value(Value::Object(body))
        .map_err(|_| refusal(Code::BrokerRequestInvalid))?;
    if cancel.org != org {
        return Err(Refusal::from(Code::BrokerRequestInvalid).with_cause("org"));
    }
    let cancelled = executors.cancel(&cancel)?;
    let mut answer = Json::new();
    answer.insert("cancelled".into(), Value::from(cancelled));
    Ok(answer)
}

/// `oauth.exchange`, `oauth.refresh`, `oauth.forget` of enrolment `org`, on the executor that
/// dials public addresses (an OAuth endpoint is never a local connection). A body naming another
/// org is refused before anything is resolved, as `exec` is.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID` (cause `org`) for another or no org; the executor's refusal.
pub async fn oauth(
    executors: &Executors,
    org: OrgId,
    t: &str,
    body: Json,
) -> Result<Json, Refusal> {
    let named = body
        .get("org")
        .and_then(Value::as_str)
        .and_then(|text| text.parse::<OrgId>().ok());
    if named != Some(org) {
        return Err(Refusal::from(Code::BrokerRequestInvalid)
            .with_cause("org")
            .with_meta("field", "org"));
    }
    let bytes = serde_json::to_vec(&Value::Object(body))
        .map_err(|_| refusal(Code::BrokerRequestInvalid))?;
    let exec = executors.plain();
    let answer = match t {
        "oauth.exchange" => bma_exec::oauth::exchange(exec, &bytes).await?,
        "oauth.refresh" => bma_exec::oauth::refresh(exec, &bytes).await?,
        "oauth.forget" => bma_exec::oauth::forget(exec, &bytes).await?,
        _ => return Err(refusal(Code::HelperUnsupported)),
    };
    match answer {
        Value::Object(map) => Ok(map),
        _ => Err(refusal(Code::HelperUnsupported)),
    }
}
