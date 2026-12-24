//! Changes arriving over the tunnel (`105/05` step 10). After any applied change the daemon sends
//! a `status` frame at once with [`GateStatus`], so the cloud's view is never behind for longer
//! than a round trip.
//!
//! | Change | Rule |
//! |---|---|
//! | `bma.gate-change.v1` signed by a pinned `high` key | `rev` strictly greater, `before_sha256` equals the stored set, SHA-256 of the replacement's JCS equals the signed `after_sha256` |
//! | Unsigned gate config | Additive only (106 decision 066): every existing rule byte for byte, `consent_from_cloud` unchanged, new ids beside them in any place |
//! | Approver add or resume | Refused until `108/08` lands the device statements |
//! | Unsigned approver revoke | Suspends the pin: it can only deny |

use bma_types::Code;
use serde::{Deserialize, Serialize};

use crate::approvers::{Signature, count};
use crate::encoding::jcs;
use crate::gates::GateSet;
use crate::ledger::{CLOCK_SKEW, Consumption, Ledger};
use crate::pins::{Pins, Tier};
use crate::reason::Refusal;
use crate::statement::{GateChange, parse};

/// What the `status` frame reports after a change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateStatus {
    /// The applied `rev`.
    pub rev: u64,
    /// SHA-256 of the applied set's JCS.
    pub sha256: String,
}

impl GateStatus {
    /// The status of a set.
    #[must_use]
    pub fn of(set: &GateSet) -> Self {
        Self {
            rev: set.rev,
            sha256: set.sha256(),
        }
    }
}

/// This enrolment: a statement must name it.
#[derive(Clone, Copy, Debug)]
pub struct Enrolment<'a> {
    /// The helper id.
    pub helper: &'a str,
    /// The org UUID.
    pub org: &'a str,
}

/// A signed gate change as the tunnel delivers it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedGateChange {
    /// The JCS text of the `bma.gate-change.v1` statement.
    pub statement: String,
    /// Its signatures.
    pub signatures: Vec<Signature>,
    /// The set that replaces the stored one.
    pub replacement: GateSet,
}

fn refused() -> Refusal {
    Refusal::code(Code::HelperGateSignature)
}

/// Applies a signed change. Returns the new set; the caller saves it with
/// [`crate::store::TrustDir::replace_gates`], which refuses it if the set moved meanwhile.
/// The statement's nonce is consumed in `ledger` first, so it cannot be replayed: consume, then
/// save. A save that fails after that loses the change, and the person signs it again; a replay
/// never applies it twice.
///
/// # Errors
///
/// `X_HELPER_GATE_SIGNATURE` for anything short of every rule: the stored set is unchanged.
pub fn apply_signed(
    current: &GateSet,
    change: &SignedGateChange,
    pins: &Pins,
    enrolment: Enrolment<'_>,
    ledger: &dyn Ledger,
    now: u64,
) -> Result<GateSet, Refusal> {
    let statement: GateChange = parse(&change.statement).map_err(|_| refused())?;
    count(
        pins,
        &change.signatures,
        change.statement.as_bytes(),
        Tier::High,
        1,
    )
    .map_err(|_| refused())?;
    let named = statement
        .helpers
        .iter()
        .any(|helper| helper == enrolment.helper);
    // Inside its window: not past `exp`, and not issued in the future either.
    let fresh = now <= statement.exp.saturating_add(CLOCK_SKEW)
        && statement.iat <= now.saturating_add(CLOCK_SKEW);
    let replacement = &change.replacement;
    let applies = named
        && fresh
        && statement.org == enrolment.org
        && statement.rev > current.rev
        && replacement.rev == statement.rev
        && statement.before_sha256 == current.sha256()
        && replacement.sha256() == statement.after_sha256
        && replacement.validate().is_ok();
    let key = Consumption::statement_key(&statement.nonce);
    if !applies || ledger.seen(&key).map_err(|_| refused())? {
        return Err(refused());
    }
    ledger
        .commit(&Consumption {
            once: vec![key],
            until: statement.exp.saturating_add(CLOCK_SKEW),
            task: None,
        })
        .map_err(|_| refused())?;
    Ok(replacement.clone())
}

/// Applies an unsigned config from the cloud: only an addition. Identical to the stored set is a
/// no-op.
///
/// # Errors
///
/// `X_HELPER_GATE_SIGNATURE` when any stored rule is missing or differs by a byte, when
/// `consent_from_cloud` changed, when `rev` is not exactly one above the stored one (so a cloud
/// cannot spend the counter), or when the result is not a valid set: refused whole.
pub fn apply_unsigned(current: &GateSet, incoming: &GateSet) -> Result<GateSet, Refusal> {
    if incoming == current {
        return Ok(current.clone());
    }
    let additive = keeps_every_rule(current, incoming)
        && incoming.rev == current.rev.saturating_add(1)
        && incoming.validate().is_ok();
    if additive {
        Ok(incoming.clone())
    } else {
        Err(refused())
    }
}

/// `true` when every rule of `base` is in `incoming` unchanged (id, class, match, level, tier,
/// quorum), compared both as values and as JCS bytes. No semantic comparison is attempted.
#[must_use]
pub fn keeps_rules(base: &GateSet, incoming: &GateSet) -> bool {
    base.rules.iter().all(|rule| {
        incoming
            .rules
            .iter()
            .find(|candidate| candidate.id == rule.id)
            .is_some_and(|candidate| {
                candidate == rule && jcs(candidate).is_some() && jcs(candidate) == jcs(rule)
            })
    })
}

/// [`keeps_rules`], and `consent_from_cloud` unchanged: what an unsigned config may do (add).
#[must_use]
pub fn keeps_every_rule(base: &GateSet, incoming: &GateSet) -> bool {
    incoming.consent_from_cloud == base.consent_from_cloud && keeps_rules(base, incoming)
}

/// An approver change relayed by the cloud, before `108/08` gives it statements.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
pub enum CloudApproverChange {
    /// Would add a pin.
    Add {
        /// Whatever the cloud sent. Never read.
        statement: serde_json::Value,
    },
    /// Would lift a suspend or a pause.
    Resume {
        /// Whatever the cloud sent. Never read.
        statement: serde_json::Value,
    },
    /// Unsigned revoke of one device.
    Revoke {
        /// The device.
        device: String,
    },
}

/// Applies a cloud approver change. Returns whether the pins changed.
///
/// # Errors
///
/// `X_HELPER_KEY_NOT_PINNED` for an add or a resume: until `108/08` lands the statement parser,
/// nothing the cloud sends can add trust.
pub fn apply_cloud_approver(
    pins: &mut Pins,
    change: &CloudApproverChange,
) -> Result<bool, Refusal> {
    match change {
        CloudApproverChange::Add { .. } | CloudApproverChange::Resume { .. } => {
            Err(Refusal::code(Code::HelperKeyNotPinned))
        }
        CloudApproverChange::Revoke { device } => Ok(pins.suspend(device)),
    }
}
