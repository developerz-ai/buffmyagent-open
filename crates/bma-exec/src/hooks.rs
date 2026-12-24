//! The seams an executor's host fills: the gate ([`GateCheck`]), the durable record of spent
//! approval nonces ([`ApprovalStore`]) and the replay record of request ids ([`SeenIds`]).
//!
//! The sidecar's gate allows (the app already decided) unless the secret was sealed with signed
//! gates (slice 25, [`GateInput::signed_gates`]); the helper's is `105/05`. The helper's approval store is `consumed.redb` (`105/05`), the
//! sidecar's a create-only object in the key store bucket every replica shares (slice 25).
//! [`MemoryApprovals`] is the in-process one, for tests and a single replica.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use bma_broker::Refusal;
use bma_types::{Code, OrgId};

pub use crate::gate_facts::GateInput;
use crate::message::ExecRequest;
use crate::result::ExecResult;

/// What the gate decided when it lets a call pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GateOutcome {
    /// A gate matched (and was satisfied): a write is then never re-sent to a new URL.
    pub matched: bool,
}

/// Decides whether a call may be sent. Runs after the canonical request is built and before
/// anything is injected.
pub trait GateCheck: Send + Sync {
    /// `Ok` lets the call pass.
    ///
    /// # Errors
    ///
    /// The refusal the executor answers with (`X_HELPER_APPROVAL_REFUSED` on a helper).
    fn check(&self, input: &GateInput<'_>) -> Result<GateOutcome, Refusal>;
}

/// The default gate: everything passes. The sidecar uses it: the app's policy already decided.
#[derive(Clone, Copy, Debug, Default)]
pub struct AllowAll;

impl GateCheck for AllowAll {
    fn check(&self, _: &GateInput<'_>) -> Result<GateOutcome, Refusal> {
        Ok(GateOutcome::default())
    }
}

/// The durable record of approval nonces already spent. A nonce is consumed before the call is
/// sent, so a proof runs at most once even when the call then fails.
pub trait ApprovalStore: Send + Sync {
    /// Records `nonce` for `org`.
    ///
    /// # Errors
    ///
    /// `X_HELPER_APPROVAL_REFUSED` when it was already there (a replay), or the store's own
    /// failure. Either way nothing is sent.
    fn consume(&self, org: OrgId, nonce: &str, exp: u64) -> Result<(), Code>;
}

/// Told of every request the executor admitted, right after its id entered the replay record
/// and before anything is resolved or dialled. The helper records the id durably here, so a
/// request is a replay after a restart too. A refusal stops the request.
pub trait Admission: Send + Sync {
    /// Request `id`, valid until `exp`, was admitted.
    ///
    /// # Errors
    ///
    /// The refusal the request is answered with; nothing of it runs.
    fn admitted(&self, id: &str, exp: u64) -> Result<(), Refusal>;

    /// Request `id`, admitted, was refused before it wrote anything upstream (a full pool or
    /// lane, an open breaker): it may be sent again under its id. Never called once anything of
    /// it was sent or its approval was spent ([`bma_broker::sent`]). The default keeps the
    /// record.
    fn release(&self, id: &str) {
        let _ = id;
    }
}

/// Step 7b: an approval's nonce is spent before anything is sent. An open breaker refuses first
/// (`timeout` is the kind's code), so the retry it asks for can still use the approval. Once
/// spent, the call counts as sent: its id is never released, and its answer offers no retry.
///
/// # Errors
///
/// The breaker's refusal, or the approval store's.
///
/// The store is asked on the blocking pool: the helper's is a file, the sidecar's the key store
/// every replica shares.
pub(crate) async fn spend_approval(
    exec: &crate::Executor,
    request: &ExecRequest,
    timeout: Code,
) -> Result<(), Refusal> {
    if request.approval.is_none() {
        return Ok(());
    }
    let breakers = &exec.pools.breakers;
    if let Some(retry) = breakers.blocked(request.org, request.connection.id) {
        return Err(crate::pools::breaker_open(timeout, retry));
    }
    let approvals = exec.parts.approvals.clone();
    let (org, nonce, exp) = (request.org, request.nonce.clone(), request.exp);
    // A store that did not answer proves nothing unused: refused, and nothing is sent.
    tokio::task::spawn_blocking(move || approvals.consume(org, &nonce, exp))
        .await
        .map_err(|_| Refusal::from(Code::HelperApprovalRefused))??;
    bma_broker::sent::mark();
    Ok(())
}

/// `meta.reason` of a refusal that came after the call's approval was spent: the app asks the
/// person for a new approval instead of offering a retry (review round 3, R3-3).
pub const APPROVAL_SPENT: &str = "approval_spent";

/// The refusal of an approved exchange the upstream turned away for its session or its token:
/// `X_HELPER_APPROVAL_REFUSED`, cause and `meta.reason` [`APPROVAL_SPENT`]. The approval covered
/// one transmission and that one went out, so the same bytes are not sent again under it
/// (review round 4, 3).
pub(crate) fn spent() -> Refusal {
    Refusal::from(Code::HelperApprovalRefused)
        .with_cause(APPROVAL_SPENT)
        .with_meta("reason", APPROVAL_SPENT)
}

/// `result`, marked [`APPROVAL_SPENT`] when it is a refusal of an approved call whose approval
/// was spent.
pub(crate) fn after_spend(request: &ExecRequest, mut result: ExecResult) -> ExecResult {
    if request.approval.is_some() && result.code.is_some() && result.meta.reason.is_none() {
        result.meta.reason = Some(APPROVAL_SPENT.to_owned());
    }
    result
}

/// Approval nonces in this process's memory.
#[derive(Debug, Default)]
pub struct MemoryApprovals {
    spent: Mutex<HashSet<(OrgId, String)>>,
}

impl ApprovalStore for MemoryApprovals {
    fn consume(&self, org: OrgId, nonce: &str, _exp: u64) -> Result<(), Code> {
        let mut spent = self.spent.lock().map_err(|_| Code::HelperApprovalRefused)?;
        if spent.insert((org, nonce.to_owned())) {
            Ok(())
        } else {
            Err(Code::HelperApprovalRefused)
        }
    }
}

/// The most ids one process remembers. Past it the oldest expiry goes first; an id is dropped
/// only once its `exp` has passed, so a full record refuses new work instead of forgetting.
pub const SEEN_MAX: usize = 1 << 20;

/// Request ids this process has run, until their `exp`: a replayed `id` is refused.
#[derive(Debug, Default)]
pub struct SeenIds {
    ids: Mutex<HashMap<String, u64>>,
}

impl SeenIds {
    /// Records `id` until `exp`.
    ///
    /// # Errors
    ///
    /// `X_BROKER_REQUEST_REPLAYED` for an id already recorded, `X_HELPER_BUSY` when the record
    /// is full of ids that have not expired yet.
    pub fn record(&self, id: &str, exp: u64, now: u64) -> Result<(), Code> {
        let mut ids = self.ids.lock().map_err(|_| Code::HelperBusy)?;
        if ids.contains_key(id) {
            return Err(Code::BrokerRequestReplayed);
        }
        if ids.len() >= SEEN_MAX {
            ids.retain(|_, until| *until >= now);
            if ids.len() >= SEEN_MAX {
                return Err(Code::HelperBusy);
            }
        }
        ids.insert(id.to_owned(), exp);
        Ok(())
    }

    /// Forgets `id`: its call was refused before anything was sent (a full pool or lane, an open
    /// breaker), or its admission was refused after it was recorded. Sending it again is not a
    /// replay.
    pub fn forget(&self, id: &str) {
        if let Ok(mut ids) = self.ids.lock() {
            ids.remove(id);
        }
    }
}
