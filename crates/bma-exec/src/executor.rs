//! [`Executor::run`]: one [`ExecRequest`] in, one [`ExecResult`] out, dispatched by the
//! connection's kind. The order of the steps is fixed and a later step never runs once an
//! earlier one refused (slice 09, step 1 table).

use std::sync::Arc;

use bma_broker::{Broker, Refusal};
use bma_resolve::{Cache, Clock, Keyring, Source};
use bma_types::Code;
use serde::Deserialize;

use crate::handle::HandleSink;
use crate::hooks::{Admission, ApprovalStore, GateCheck, SeenIds};
use crate::message::{ExecRequest, Kind, VERSION};
use crate::oauth::OAuthCustody;
use crate::result::ExecResult;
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
    pub(crate) admission: Option<Arc<dyn Admission>>,
}

impl Executor {
    /// An executor over `parts`, with an empty replay record and value cache.
    #[must_use]
    pub fn new(parts: Parts) -> Self {
        Self {
            parts,
            seen: Arc::new(SeenIds::default()),
            cache: Arc::new(Cache::new()),
            oauth: None,
            admission: None,
        }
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
            admission: self.admission.clone(),
        }
    }

    /// This executor telling `admission` of every request it admits ([`Admission`]); a sibling
    /// made with [`Executor::with_profile`] tells the same one.
    #[must_use]
    pub fn with_admission(mut self, admission: Arc<dyn Admission>) -> Self {
        self.admission = Some(admission);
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
    pub async fn run(&self, mut request: ExecRequest) -> ExecResult {
        let started = std::time::Instant::now();
        if let Err(refusal) = check::admit(self, &request) {
            return ExecResult::refusal(&request.id, &refusal);
        }
        let mut result = match request.connection.kind {
            // The kind request is moved out, not cloned: a large body is held once.
            Kind::Http => match http::parse_owned(std::mem::take(&mut request.request)) {
                Ok(parsed) => http::run_parsed(self, &request, parsed).await,
                Err(refusal) => ExecResult::refusal(&request.id, &refusal),
            },
            Kind::McpHttp => match http::parse_owned(std::mem::take(&mut request.request)) {
                Ok(parsed) => mcp_http::run(self, &request, parsed).await,
                Err(refusal) => ExecResult::refusal(&request.id, &refusal),
            },
            Kind::Sql => sql::run(self, &request).await,
            Kind::CfPublish | Kind::Imap => {
                ExecResult::refusal(&request.id, &Refusal::from(Code::HelperUnsupported))
            }
        };
        result.timing_ms.total = elapsed_ms(started);
        result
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
