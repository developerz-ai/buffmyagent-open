//! The approval gate in the browser core: `bma_approval::Gate::check`, the same check a helper
//! runs, on the same facts (`bma_exec::gate_facts`, the MCP tool of the body included), over
//! trust roots the host passes in, with the host's consumed-nonce store as its ledger. A proof releases one request once; the keys it consumes are written to the host's
//! store before anything is sent.
//!
//! The ledger trait is synchronous and the store is not, so the keys a proof may consume (the
//! request nonce and the request id) are read before the check, and the check runs on that
//! snapshot plus what this worker consumed itself. A task scope counts uses across calls, which
//! a snapshot cannot hold safely: its proofs are refused here (fail closed) until the store can
//! count (105/21).

use std::cell::RefCell;

use bma_approval::ledger::{CLOCK_SKEW, Consumption, Ledger};
use bma_approval::sealed::Opened;
use bma_approval::{ApprovalProof, CallContext, Consent, Gate, GateSet, Pins, Reason};
use bma_broker::Refusal;
use bma_exec::gate_facts::GateInput;
use bma_exec::gate_facts::{facts_of, token_kind};
use bma_types::Code;

use crate::Inner;

/// The trust roots, as the host loaded them: pins and gate set, or the built-in set.
pub(crate) fn trust(pins: Option<Pins>, gates: Option<GateSet>) -> Gate {
    Gate::new(
        pins.map_or(Opened::Missing, Opened::Ok),
        gates.map_or(Opened::Missing, Opened::Ok),
    )
}

fn refused(reason: Reason) -> Refusal {
    Refusal::from(Code::HelperApprovalRefused)
        .with_cause(reason.as_str())
        .with_meta("reason", reason.as_str())
}

fn from_approval(refusal: bma_approval::Refusal) -> Refusal {
    refusal.reason.map_or(Refusal::from(refusal.code), refused)
}

/// The ledger the check runs on: keys the store already holds, then what the check commits.
struct Snapshot {
    stored: bool,
    keys: Vec<String>,
    committed: RefCell<Option<Consumption>>,
}

impl Ledger for Snapshot {
    fn seen(&self, key: &str) -> Result<bool, bma_approval::Refusal> {
        Ok(self.stored && self.keys.iter().any(|known| known == key))
    }

    fn uses(&self, _key: &str) -> Result<u32, bma_approval::Refusal> {
        Ok(0)
    }

    fn commit(&self, consumption: &Consumption) -> Result<(), bma_approval::Refusal> {
        if consumption.task.is_some() {
            return Err(bma_approval::Refusal::approval(Reason::Replayed));
        }
        *self.committed.borrow_mut() = Some(consumption.clone());
        Ok(())
    }
}

/// Decides the call in `input` and spends its proof in the host's store. Answers whether a rule
/// matched.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID` for a body a rule cannot be applied to (`gate_facts::facts_of`);
/// `X_HELPER_APPROVAL_REFUSED` with its reason; `replayed` too when the host's store does not
/// persist, because nothing would then show that the proof was used before;
/// `X_BROKER_REQUEST_REPLAYED` when the store does not take the spent keys.
pub(crate) async fn check(core: &Inner, input: &GateInput<'_>, now: u64) -> Result<bool, Refusal> {
    let request = input.request;
    let facts = facts_of(input, &core.gate, now)?;
    let proof: Option<ApprovalProof> = match input.approval {
        None => None,
        Some(value) => {
            Some(serde_json::from_value(value.clone()).map_err(|_| refused(Reason::BadSignature))?)
        }
    };
    if proof.is_some() && !core.host.remembers() {
        return Err(refused(Reason::Replayed)
            .with_cause("the store of used approvals does not outlive the browser"));
    }
    let keys = vec![
        Consumption::nonce_key(&input.canonical.nonce),
        Consumption::id_key(&request.id),
    ];
    let stored = proof.is_some() && core.host.consumed(&keys).await;
    let ledger = Snapshot {
        stored,
        keys,
        committed: RefCell::new(None),
    };
    let context = CallContext {
        request: input.canonical,
        exec_id: &request.id,
        facts: &facts,
        token_kind: token_kind(request.actor.token_kind),
        client: request.actor.client.as_deref(),
        consent: Consent {
            confirmed_by_user: input.consent.confirmed_by_user,
            attended: input.consent.attended,
        },
        approval: proof.as_ref(),
    };
    let verdict = core
        .gate
        .check(&context, &ledger, now)
        .map_err(from_approval)?;
    let matched = !matches!(verdict, bma_approval::Verdict::Ungated);
    // A proof sent with a call that did not need it is spent all the same, as on a helper.
    let spent = ledger.committed.into_inner().or_else(|| {
        proof.as_ref().map(|_| Consumption {
            once: vec![Consumption::nonce_key(&input.canonical.nonce)],
            until: input.canonical.exp.saturating_add(CLOCK_SKEW),
            task: None,
        })
    });
    if let Some(spent) = spent {
        // Claimed here, with no await since the check: a second call in flight with the same
        // proof finds the keys taken.
        if !core.claim(&spent.once, spent.until, now) {
            return Err(refused(Reason::Replayed));
        }
        core.host
            .consume(&spent.once, spent.until)
            .await
            .map_err(Refusal::from)?;
    }
    Ok(matched)
}
