//! [`Executor::run`]: one [`ExecRequest`] in, one [`ExecResult`] out, dispatched by the
//! connection's kind. The order of the steps is fixed and a later step never runs once an
//! earlier one refused (slice 09, step 1 table).

use std::sync::Arc;

use bma_broker::pool::DrainScope;
use bma_broker::{Broker, Limits, Refusal};
use bma_resolve::{Cache, Clock, Keyring, Source};
use bma_types::Code;
use serde::Deserialize;
use tokio::time::Instant;

use crate::handle::HandleSink;
use crate::hooks::{Admission, ApprovalStore, GateCheck, SeenIds};
use crate::message::{ExecRequest, Kind, VERSION};
use crate::oauth::OAuthCustody;
use crate::pools::{DrainReport, Pools, PoolsConfig, full};
use crate::result::{ExecFlag, ExecResult};
use crate::work::{Cancel, Entered, stop_refusal};
use crate::{check, http, mcp_http, sql};

/// What an executor is built from. The sidecar and the helper differ only here.
pub struct Parts {
    /// The one HTTP client, with the host's resolver, dialer, trust and profile.
    pub broker: Broker,
    /// Opens sealed items: the sidecar's managed keyring or the helper's private one.
    pub keyring: Arc<dyn Keyring + Send + Sync>,
    /// 1Password, when this executor has the CLI (slice 08).
    pub op: Option<Arc<dyn Source + Send + Sync>>,
    /// Bitwarden Secrets Manager, when this executor has the CLI (slice 08).
    pub bw: Option<Arc<dyn Source + Send + Sync>>,
    /// Unix seconds.
    pub clock: Arc<dyn Clock + Send + Sync>,
    /// Where bodies over `inline_bytes` go.
    pub handles: Arc<dyn HandleSink>,
    /// The gate hook.
    pub gate: Arc<dyn GateCheck>,
    /// Spent approval nonces.
    pub approvals: Arc<dyn ApprovalStore>,
    /// This process's name, carried by every handle it makes so reads come back here.
    pub replica: String,
}

/// The executor shared by the sidecar and the helper.
pub struct Executor {
    pub(crate) parts: Parts,
    pub(crate) seen: Arc<SeenIds>,
    pub(crate) cache: Arc<Cache>,
    pub(crate) oauth: Option<Arc<OAuthCustody>>,
    pub(crate) pools: Pools,
    pub(crate) admission: Option<Arc<dyn Admission>>,
    pub(crate) cancels: sql::guard::Cancels,
}

impl Executor {
    /// An executor over `parts`, with an empty replay record and value cache.
    #[must_use]
    pub fn new(parts: Parts) -> Self {
        let site = crate::pools::site_of(&parts.broker.profile);
        Self {
            parts,
            seen: Arc::new(SeenIds::default()),
            cache: Arc::new(Cache::new()),
            oauth: None,
            pools: Pools::new(PoolsConfig::new(site)),
            admission: None,
            cancels: sql::guard::Cancels::default(),
        }
    }

    /// This executor with pools of other numbers than its site's defaults (slice 19).
    #[must_use]
    pub fn with_pools(mut self, config: PoolsConfig) -> Self {
        self.pools = Pools::new(config);
        self
    }

    /// The pools.
    #[must_use]
    pub fn pools(&self) -> &Pools {
        &self.pools
    }

    /// Closes the pooled entries in `scope`: idle ones at once, busy ones on release, and stops
    /// what still runs after the hard stop.
    pub async fn drain(&self, scope: &DrainScope) -> DrainReport {
        self.pools.drain(scope).await
    }

    /// Stops the queued and running calls of one actor or grant.
    ///
    /// # Errors
    ///
    /// `X_BROKER_REQUEST_INVALID` for a malformed cancel.
    pub fn cancel(&self, cancel: &Cancel) -> Result<usize, Refusal> {
        self.pools.cancel(cancel)
    }

    /// This executor with upstream OAuth token custody (slice 11): where token sets are kept and
    /// how a refresh is serialized. Replicas that serve one org share both.
    #[must_use]
    pub fn with_oauth(mut self, custody: Arc<OAuthCustody>) -> Self {
        self.oauth = Some(custody);
        self
    }

    /// A sibling executor for one enrolment that differs only in the broker's `profile`: it
    /// shares this one's replay record, value cache and OAuth custody, so a request id runs at
    /// most once across both and an evicted value is gone from both. The helper keeps one with
    /// `Profile::Helper { local_marked: false }` and one with `true` (`105/06`, `105/18`).
    #[must_use]
    pub fn with_profile(&self, profile: bma_broker::Profile) -> Self {
        let parts = &self.parts;
        let site = crate::pools::site_of(&profile);
        Self {
            parts: Parts {
                broker: Broker {
                    profile,
                    ..parts.broker.clone()
                },
                keyring: Arc::clone(&parts.keyring),
                op: parts.op.clone(),
                bw: parts.bw.clone(),
                clock: Arc::clone(&parts.clock),
                handles: Arc::clone(&parts.handles),
                gate: Arc::clone(&parts.gate),
                approvals: Arc::clone(&parts.approvals),
                replica: parts.replica.clone(),
            },
            seen: Arc::clone(&self.seen),
            cache: Arc::clone(&self.cache),
            oauth: self.oauth.clone(),
            // Its own pools: a connection screened under one profile is never handed to the
            // other. Its calls are its own work, so a cancel or drain is sent to each sibling.
            pools: Pools::new(PoolsConfig::new(site)),
            admission: self.admission.clone(),
            cancels: self.cancels.clone(),
        }
    }

    /// This executor telling `admission` of every request it admits ([`Admission`]); a sibling
    /// made with [`Executor::with_profile`] tells the same one.
    #[must_use]
    pub fn with_admission(mut self, admission: Arc<dyn Admission>) -> Self {
        self.admission = Some(admission);
        self
    }

    /// Admits a call a capability runs itself (a stdio `mcp.call`) as an `exec` is admitted:
    /// refused once `exp` has passed, then recorded in the replay record and told to the host's
    /// [`Admission`] (on a helper, the durable ledger and the `exp` ceiling). A refused
    /// admission frees the id. `id` is the caller's own, in a namespace of its own (`mcp:…`), so
    /// it never meets an `exec`'s ULID; its shape is the caller's to check.
    ///
    /// # Errors
    ///
    /// `X_BROKER_REQUEST_EXPIRED`, `X_BROKER_REQUEST_REPLAYED`, `X_HELPER_BUSY`, or the
    /// admission's refusal (`X_BROKER_REQUEST_INVALID` cause `exp` past the ceiling).
    pub fn admit_call(&self, id: &str, exp: u64) -> Result<(), Refusal> {
        let now = self.now();
        if exp <= now {
            return Err(Code::BrokerRequestExpired.into());
        }
        check::record(self, id, exp, now)
    }

    /// The parts it was built from.
    #[must_use]
    pub fn parts(&self) -> &Parts {
        &self.parts
    }

    /// Unix seconds, from the executor's clock.
    #[must_use]
    pub fn now(&self) -> u64 {
        self.parts.clock.now()
    }

    /// Drops every cached value of `items` (`secret.evict`).
    pub fn evict(&self, items: &[bma_types::ItemId]) {
        for item in items {
            self.cache.evict(*item);
        }
    }

    /// Drops every cached value (the kill switch, `105/14`). Siblings made by
    /// [`Executor::with_profile`] share the cache, so they lose it too.
    pub fn evict_all(&self) {
        self.cache.evict_all();
    }

    /// Waits, at most `bound`, for the server-side cancels of SQL statements whose calls were
    /// dropped (a cancelled tunnel request, the kill switch). Answers how many statements could
    /// not be confirmed gone from their server: a kill counts them as survivors.
    pub async fn settle_cancels(&self, bound: std::time::Duration) -> usize {
        self.cancels.settle(bound).await
    }

    /// [`Executor::settle_cancels`] for the cancels whose call `within` admits (its project and
    /// run): a project or run kill counts its own statements.
    pub async fn settle_cancels_where(
        &self,
        bound: std::time::Duration,
        within: &(dyn Fn(&sql::CancelTag) -> bool + Sync),
    ) -> usize {
        self.cancels.settle_where(bound, within).await
    }

    /// How many server-side cancels this executor and its siblings handed to the runtime so far
    /// (a statement past its deadline, a dropped call), for `doctor` and tests.
    #[must_use]
    pub fn cancels_handed(&self) -> u64 {
        self.cancels.handed()
    }

    /// Parses `bytes` strictly, then runs it. A `v` other than 1 is `X_HELPER_UNSUPPORTED`
    /// before anything else is read; any other parse failure `X_BROKER_REQUEST_INVALID`.
    pub async fn run_json(&self, bytes: &[u8]) -> ExecResult {
        match parse(bytes) {
            Ok(request) => self.run(request).await,
            Err((id, refusal)) => ExecResult::refusal(&id, &refusal),
        }
    }

    /// Runs one parsed request.
    pub async fn run(&self, request: ExecRequest) -> ExecResult {
        self.run_entered(request, None).await
    }

    /// [`Executor::run`] for a call registered as work when its batch started, so a cancel reaches
    /// it while it waits for a worker; one stopped by then answers before admission.
    pub(crate) async fn run_entered(
        &self,
        mut request: ExecRequest,
        entered: Option<Entered>,
    ) -> ExecResult {
        let started = std::time::Instant::now();
        if let Some(code) = entered.as_ref().and_then(|e| e.stop.fired()) {
            return ExecResult::refusal(&request.id, &stop_refusal(code));
        }
        if let Err(refusal) = check::admit(self, &request) {
            return ExecResult::refusal(&request.id, &refusal);
        }
        // Registered before it waits for a lane: a queued call is cancelled like a running one.
        let entered =
            entered.unwrap_or_else(|| self.pools.works.enter(crate::work::facts(&request)));
        let (id, tainted_input) = (request.id.clone(), request.tainted_input);
        let stopped = entered.stop.stopped();
        // A stopped call may have written: only a call that ran to its answer can tell.
        let mut sent = true;
        let mut result = tokio::select! {
            // Biased, the stop first: a stopped call is never polled into sending.
            biased;
            code = stopped => ExecResult::refusal(&id, &stop_refusal(code)),
            // Boxed: the kind's future is large, and the watch must not double it on the stack.
            (result, wrote) = bma_broker::sent::watch(Box::pin(self.dispatch(&mut request))) => {
                sent = wrote;
                result
            }
        };
        // A full pool or lane, or an open breaker: with nothing written, the id is released (in
        // memory and in the admission's ledger) for a retry; else it is kept, and none offered.
        if result.meta.pool || result.meta.breaker {
            if sent {
                (result.meta.pool, result.meta.breaker) = (false, false);
                result.meta.retry_after_ms = None;
            } else {
                self.seen.forget(&id);
                if let Some(admission) = &self.admission {
                    admission.release(&id);
                }
            }
        }
        // An input filled from another call's output (a step, or the app's own graph): its
        // result says so, whatever kind ran it.
        if tainted_input && !result.flags.contains(&ExecFlag::TaintedInput) {
            result.flags.push(ExecFlag::TaintedInput);
        }
        result.timing_ms.total = elapsed_ms(started);
        result
    }

    /// A place in the connection's lane, then the kind's run.
    async fn dispatch(&self, request: &mut ExecRequest) -> ExecResult {
        let deadline = Limits::from(request.limits).deadline;
        let wait = self.pools.acquire_wait().min(deadline);
        let (org, connection) = (request.org, request.connection.id);
        let Some(_lane) = self
            .pools
            .lanes
            .enter(org, connection, Instant::now() + wait)
            .await
        else {
            let code = match request.connection.kind {
                Kind::Sql => Code::SqlTimeout,
                _ => Code::HostTimeout,
            };
            return ExecResult::refusal(&request.id, &full(code, wait));
        };
        match request.connection.kind {
            // The kind request is moved out, not cloned: a large body is held once.
            Kind::Http => match http::parse_owned(std::mem::take(&mut request.request)) {
                Ok(parsed) => http::run_parsed(self, request, parsed).await,
                Err(refusal) => ExecResult::refusal(&request.id, &refusal),
            },
            Kind::McpHttp => match http::parse_owned(std::mem::take(&mut request.request)) {
                Ok(parsed) => mcp_http::run(self, request, parsed).await,
                Err(refusal) => ExecResult::refusal(&request.id, &refusal),
            },
            Kind::Sql => sql::run(self, request).await,
            Kind::CfPublish | Kind::Imap => {
                ExecResult::refusal(&request.id, &Refusal::from(Code::HelperUnsupported))
            }
        }
    }
}

/// Milliseconds since `since`, saturating.
pub(crate) fn elapsed_ms(since: std::time::Instant) -> u64 {
    u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// The id, when it can be read, for the refusal of a message that does not parse.
#[derive(Deserialize)]
struct Peek {
    v: Option<serde_json::Value>,
    id: Option<serde_json::Value>,
}

/// Strict parse. The version is checked first, so a v2 message with fields v1 does not know is
/// refused as unsupported, not as malformed.
pub fn parse(bytes: &[u8]) -> Result<ExecRequest, (String, Refusal)> {
    let peek: Peek = serde_json::from_slice(bytes)
        .map_err(|_| (String::new(), Refusal::from(Code::BrokerRequestInvalid)))?;
    let id = match peek.id {
        Some(serde_json::Value::String(id)) if check::is_ulid(&id) => id,
        _ => String::new(),
    };
    if peek.v != Some(serde_json::Value::from(VERSION)) {
        return Err((id, Refusal::from(Code::HelperUnsupported)));
    }
    serde_json::from_slice(bytes).map_err(|error| {
        // The serde message can quote the input; only its category goes out.
        let cause = if error.is_data() { "shape" } else { "syntax" };
        (
            id,
            Refusal::from(Code::BrokerRequestInvalid).with_cause(cause),
        )
    })
}
