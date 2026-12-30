//! [`Executor::run`]: one [`ExecRequest`] in, one [`ExecResult`] out, dispatched by the
//! connection's kind. The order of the steps is fixed and a later step never runs once an
//! earlier one refused (slice 09, step 1 table).

use std::sync::Arc;

use bma_broker::{Broker, Capability, Limits, Refusal};
use bma_resolve::{Cache, Clock, Keyring, Source};
use bma_types::Code;
use tokio::time::Instant;

use crate::check::parse;
use crate::handle::HandleSink;
use crate::hooks::{Admission, ApprovalStore, GateCheck, SeenIds};
use crate::message::{ExecRequest, Kind};
use crate::oauth::OAuthCustody;
use crate::pools::{Pools, PoolsConfig, full};
use crate::result::ExecResult;
use crate::work::{Entered, stop_refusal};
use crate::{check, http, mcp_http, output, presign, sql};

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

    /// An executor over the same broker, sources, clock, gate, handles, approval store and
    /// [`Admission`], with another keyring, and a value cache and pooled connections of its own.
    /// Its calls are this one's work: they share the replay record, the lanes and the list of
    /// calls in flight, so a cancel, a drain or an evict here stops them too. For a call that must
    /// open what the usual keyring refuses: the sidecar's test of a candidate
    /// (`POST /v1/vault/test`, 104/27).
    #[must_use]
    pub fn with_keyring(&self, keyring: Arc<dyn Keyring + Send + Sync>) -> Self {
        let parts = &self.parts;
        let mut fresh = Self::new(Parts {
            broker: parts.broker.clone(),
            keyring,
            op: parts.op.clone(),
            bw: parts.bw.clone(),
            clock: parts.clock.clone(),
            handles: parts.handles.clone(),
            gate: parts.gate.clone(),
            approvals: parts.approvals.clone(),
            replica: parts.replica.clone(),
        });
        fresh.admission.clone_from(&self.admission);
        fresh.seen = Arc::clone(&self.seen);
        fresh.cancels = self.cancels.clone();
        fresh.pools.lanes = self.pools.lanes.clone();
        fresh.pools.works = Arc::clone(&self.pools.works);
        fresh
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
        // The stop inside the watch: what a stopped call had written by then is known too.
        let (mut result, trace) = bma_broker::sent::watch(Box::pin(async {
            tokio::select! {
                // Biased, the stop first: a stopped call is never polled into sending.
                biased;
                code = stopped => ExecResult::refusal(&id, &stop_refusal(code)),
                // Boxed: the kind's future is large, and must not be doubled on the stack.
                result = Box::pin(self.dispatch(&mut request)) => result,
            }
        }))
        .await;
        // A full pool or lane, or an open breaker: with nothing written, the id is released (in
        // memory and in the admission's ledger) for a retry; else it is kept, and none offered.
        if result.meta.pool || result.meta.breaker {
            if trace.wrote || trace.spent {
                (result.meta.pool, result.meta.breaker) = (false, false);
                result.meta.retry_after_ms = None;
            } else {
                self.seen.forget(&id);
                if let Some(admission) = &self.admission {
                    admission.release(&id);
                }
            }
        }
        output::tell_sent(&mut result, trace);
        result.mark_tainted_input(tainted_input);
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
            Kind::S3Presign => presign::run(self, request).await,
            Kind::CfPublish | Kind::Imap => {
                ExecResult::refusal(&request.id, &Capability::Kinds.refusal())
            }
        }
    }
}

/// Milliseconds since `since`, saturating.
pub(crate) fn elapsed_ms(since: std::time::Instant) -> u64 {
    u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX)
}
