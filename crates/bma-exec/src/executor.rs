//! [`Executor::run`]: one [`ExecRequest`] in, one [`ExecResult`] out, dispatched by the
//! connection's kind. The order of the steps is fixed and a later step never runs once an
//! earlier one refused (slice 09, step 1 table).

use std::sync::Arc;

use bma_broker::{Broker, Refusal};
use bma_resolve::{Cache, Clock, Keyring, Source};
use bma_types::Code;
use serde::Deserialize;

use bma_broker::pool::{DrainScope, Site};
use bma_broker::{Limits, Profile};
use tokio::time::Instant;

use crate::handle::HandleSink;
use crate::hooks::{ApprovalStore, GateCheck, SeenIds};
use crate::message::{ExecRequest, Kind, VERSION};
use crate::oauth::OAuthCustody;
use crate::pools::{DrainReport, Pools, PoolsConfig, full};
use crate::result::{ExecFlag, ExecResult};
use crate::work::{Cancel, Entered, WorkFacts};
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
    pub(crate) seen: SeenIds,
    pub(crate) cache: Arc<Cache>,
    pub(crate) oauth: Option<Arc<OAuthCustody>>,
    pub(crate) pools: Pools,
}

impl Executor {
    /// An executor over `parts`, with an empty replay record and value cache.
    #[must_use]
    pub fn new(parts: Parts) -> Self {
        let site = match parts.broker.profile {
            Profile::Cloud { .. } => Site::Sidecar,
            Profile::Helper { .. } => Site::Helper,
        };
        Self {
            parts,
            seen: SeenIds::default(),
            cache: Arc::new(Cache::new()),
            oauth: None,
            pools: Pools::new(PoolsConfig::new(site)),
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

    /// [`Executor::run`] for a call already registered as work (a batch step registers when its
    /// batch starts, so a cancel reaches it while it waits for a worker).
    pub(crate) async fn run_entered(
        &self,
        request: ExecRequest,
        entered: Option<Entered>,
    ) -> ExecResult {
        let started = std::time::Instant::now();
        if let Err(refusal) = check::admit(self, &request) {
            return ExecResult::refusal(&request.id, &refusal);
        }
        // Registered before it waits for a lane: a queued call is cancelled like a running one.
        let entered = entered.unwrap_or_else(|| self.pools.works.enter(facts(&request)));
        let stopped = entered.stop.stopped();
        let mut result = tokio::select! {
            result = self.dispatch(&request) => result,
            code = stopped => {
                let cause = if code == Code::BrokerDraining { "drained" } else { "cancelled" };
                ExecResult::refusal(&request.id, &Refusal::from(code).with_cause(cause))
            }
        };
        // A full pool or lane, or an open breaker, sent nothing: the id may be sent again.
        if result.meta.pool || result.meta.breaker {
            self.seen.forget(&request.id);
        }
        // An input filled from another call's output (a step, or the app's own graph): its
        // result says so, whatever kind ran it.
        if request.tainted_input && !result.flags.contains(&ExecFlag::TaintedInput) {
            result.flags.push(ExecFlag::TaintedInput);
        }
        result.timing_ms.total = elapsed_ms(started);
        result
    }

    /// A place in the connection's lane, then the kind's run.
    async fn dispatch(&self, request: &ExecRequest) -> ExecResult {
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
            Kind::Http => http::run(self, request).await,
            Kind::McpHttp => mcp_http::run(self, request).await,
            Kind::Sql => sql::run(self, request).await,
            Kind::CfPublish | Kind::Imap => {
                ExecResult::refusal(&request.id, &Refusal::from(Code::HelperUnsupported))
            }
        }
    }
}

/// Who and what a call is for, for `cancel` and a drain's hard stop.
pub(crate) fn facts(request: &ExecRequest) -> WorkFacts {
    let mut items: Vec<bma_types::ItemId> = request.items.iter().map(|item| item.item_id).collect();
    if let Some(secret) = &request.connection.secret {
        items.push(secret.item);
        items.extend(secret.fallback.iter().map(|fallback| fallback.item));
    }
    let actor = &request.actor;
    WorkFacts {
        org: request.org,
        connection: request.connection.id,
        items,
        // Admitted: the context builds.
        actor: check::context(request)
            .map(|context| context.actor)
            .unwrap_or_default(),
        person: actor.person.clone(),
        grant: actor.grant.clone(),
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
