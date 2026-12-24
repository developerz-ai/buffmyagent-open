//! `ApprovalProof` (`106/01`), verified in the order `105/05` step 7 fixes. The executor hands in
//! the canonical request it rebuilt from what it is about to send; the proof's copy must equal it
//! byte for byte, so a signature over anything else releases nothing.

use bma_canon::CanonicalRequest;
use serde::{Deserialize, Serialize};

use crate::approvers::{Signature, count};
use crate::gates::Requirement;
use crate::ledger::{CLOCK_SKEW, Consumption, Ledger, TaskUse};
use crate::pins::Pins;
use crate::reason::{Reason, Refusal};
use crate::statement::{TaskScope, parse};

/// What a proof releases. A list proof (bulk) is not a kind: it fails to parse and is refused,
/// until 106 publishes its bytes and vectors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProofKind {
    /// One request.
    Request,
    /// Requests inside a `bma.task-scope.v1`.
    Task,
}

/// What the cloud hands an executor with a gated call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalProof {
    /// Always 1.
    pub v: u8,
    /// Request or task.
    pub kind: ProofKind,
    /// The JCS text of the canonical request being released.
    pub canonical: String,
    /// `kind: "task"`: the JCS text of the task-scope statement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statement: Option<String>,
    /// The approvers' signatures.
    pub signatures: Vec<Signature>,
    /// The quorum the cloud asked for. Informational: the local rule's quorum is what counts.
    pub quorum: u8,
}

/// Who and what the executor is about to release.
#[derive(Clone, Copy, Debug)]
pub struct Released<'a> {
    /// The canonical request rebuilt from what will be sent.
    pub request: &'a CanonicalRequest,
    /// `ExecRequest.id`.
    pub exec_id: &'a str,
    /// The OAuth client of the call, if any (a task scope may name one instead of a run).
    pub client: Option<&'a str>,
}

/// Verifies a proof for `released` under `requirement`. Returns what to consume.
///
/// # Errors
///
/// `X_HELPER_APPROVAL_REFUSED` with the reason of the first failed step.
pub fn verify(
    proof: &ApprovalProof,
    released: Released<'_>,
    requirement: &Requirement,
    pins: &Pins,
    ledger: &dyn Ledger,
    now: u64,
) -> Result<Consumption, Refusal> {
    if proof.v != 1 {
        return Err(Reason::BadSignature.into());
    }
    let ours = released
        .request
        .canonical_bytes()
        .map_err(|_| Refusal::from(Reason::HashMismatch))?;
    match (proof.kind, proof.statement.as_deref()) {
        (ProofKind::Request, None) => {
            if proof.canonical.as_bytes() != ours.as_slice() {
                return Err(Reason::HashMismatch.into());
            }
            unexpired_and_unseen(released, ledger, now)?;
            count(
                pins,
                &proof.signatures,
                &ours,
                requirement.tier,
                requirement.quorum,
            )?;
            Ok(consumption(released, None))
        }
        (ProofKind::Task, Some(text)) => {
            task(proof, text, &ours, released, requirement, pins, ledger, now)
        }
        _ => Err(Reason::BadSignature.into()),
    }
}

#[allow(clippy::too_many_arguments)]
fn task(
    proof: &ApprovalProof,
    text: &str,
    ours: &[u8],
    released: Released<'_>,
    requirement: &Requirement,
    pins: &Pins,
    ledger: &dyn Ledger,
    now: u64,
) -> Result<Consumption, Refusal> {
    let scope: TaskScope = parse(text)?;
    // Before the signatures: no key makes a scope enough here, so `low_tier` would mislead.
    if !requirement.allows_task_scope() {
        return Err(Reason::Missing.into());
    }
    count(
        pins,
        &proof.signatures,
        text.as_bytes(),
        requirement.tier,
        1,
    )?;
    // Outside its window: past `exp`, or issued in the future (it would live past its 8 hours).
    if now > scope.exp.saturating_add(CLOCK_SKEW) || scope.iat > now.saturating_add(CLOCK_SKEW) {
        return Err(Reason::Expired.into());
    }
    if proof.canonical.as_bytes() != ours || !covers(&scope, released, requirement) {
        return Err(Reason::HashMismatch.into());
    }
    unexpired_and_unseen(released, ledger, now)?;
    let key = Consumption::task_key(&scope.nonce);
    if ledger.uses(&key)? >= scope.max_uses {
        return Err(Reason::Replayed.into());
    }
    let task = TaskUse {
        key,
        max_uses: scope.max_uses,
        until: scope.exp.saturating_add(CLOCK_SKEW),
    };
    Ok(consumption(released, Some(task)))
}

/// The request falls inside the scope: org, project, connection, run or client, class, rule,
/// method and host. ([`parse`] took only a scope naming one of a run and a client.)
fn covers(scope: &TaskScope, released: Released<'_>, requirement: &Requirement) -> bool {
    let request = released.request;
    let who = match (&scope.run, &scope.client) {
        (Some(run), None) => request.run.as_deref() == Some(run.as_str()),
        (None, Some(client)) => released.client == Some(client.as_str()),
        _ => false,
    };
    who && scope.org == request.org
        && scope.project == request.project
        && scope.connection == request.connection
        && requirement.classes.contains(&scope.class)
        && requirement.rules.contains(&scope.rule)
        && scope.methods.contains(&request.method)
        && host_of(&request.url).is_some_and(|host| host.eq_ignore_ascii_case(&scope.host))
}

fn unexpired_and_unseen(
    released: Released<'_>,
    ledger: &dyn Ledger,
    now: u64,
) -> Result<(), Refusal> {
    if now > released.request.exp.saturating_add(CLOCK_SKEW) {
        return Err(Reason::Expired.into());
    }
    let nonce = Consumption::nonce_key(&released.request.nonce);
    if ledger.seen(&nonce)? || ledger.seen(&Consumption::id_key(released.exec_id))? {
        return Err(Reason::Replayed.into());
    }
    Ok(())
}

fn consumption(released: Released<'_>, task: Option<TaskUse>) -> Consumption {
    Consumption {
        once: vec![
            Consumption::nonce_key(&released.request.nonce),
            Consumption::id_key(released.exec_id),
        ],
        until: released.request.exp.saturating_add(CLOCK_SKEW),
        task,
    }
}

/// The host of a canonical URL (already normalized by `bma-canon`): between `://` and the path,
/// without user info or port.
#[must_use]
pub fn host_of(url: &str) -> Option<&str> {
    let rest = url.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = if host.starts_with('[') {
        host.split_once(']')
            .map(|(inside, _)| &host[..=inside.len()])?
    } else {
        host.split(':').next()?
    };
    (!host.is_empty()).then_some(host)
}
