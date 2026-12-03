//! What the helper adds to the executor's admission of a request (`bma_exec::Admission`).
//!
//! | Check | Answer |
//! |---|---|
//! | `exp` more than [`MAX_AHEAD`] plus the clock skew allowance after now | `X_BROKER_REQUEST_INVALID`, cause `exp`; nothing written |
//! | the id is in `consumed.redb` (`exec:<id>`) | `X_BROKER_REQUEST_REPLAYED` |
//! | the ledger cannot be written | `X_HELPER_BUSY`; nothing runs |
//! | else | the id is recorded until `exp` plus the clock skew, then the call runs |
//!
//! A call the executor refused before it wrote anything upstream (a full pool or lane, an open
//! breaker) is released: its id leaves the ledger, so the retry the refusal asks for runs. Once
//! anything of a call was sent its id is never released.
//!
//! It runs after the executor's own checks (id, nonce, project, expiry) and its in-memory replay
//! record, so a request refused there is never recorded and can be corrected and sent again
//! under its id. Both executors of an enrolment, and every capability that runs a call through
//! `Host::executor`, share it. No constant of plan 104 bounds a request's lifetime, so the
//! ceiling is 15 minutes: ample for a call and its approval, short enough that the ledger stays
//! small.

use std::sync::Arc;

use bma_approval::ledger::{CLOCK_SKEW, Consumption, Ledger};
use bma_broker::Refusal;
use bma_exec::Admission;
use bma_resolve::Clock;
use bma_types::Code;

use crate::trust::Trust;

/// The furthest `exp` may lie ahead of now, in seconds.
pub const MAX_AHEAD: u64 = 15 * 60;

/// `X_BROKER_REQUEST_INVALID` (cause `exp`) for an `exp` past the ceiling at `now`: [`MAX_AHEAD`]
/// plus `CLOCK_SKEW`, since the cloud's clock may run ahead of this machine's.
///
/// # Errors
///
/// As above.
pub fn exp_within_ceiling(exp: u64, now: u64) -> Result<(), Refusal> {
    if exp > now.saturating_add(MAX_AHEAD).saturating_add(CLOCK_SKEW) {
        return Err(Refusal::from(Code::BrokerRequestInvalid).with_cause("exp"));
    }
    Ok(())
}

/// The ledger key of an admitted request id.
#[must_use]
pub fn id_key(id: &str) -> String {
    format!("exec:{id}")
}

/// Records admitted request ids in one enrolment's `consumed.redb`.
pub struct ExecIds {
    trust: Arc<Trust>,
    clock: Arc<dyn Clock + Send + Sync>,
}

impl ExecIds {
    /// Over `trust`'s ledger.
    #[must_use]
    pub fn new(trust: Arc<Trust>, clock: Arc<dyn Clock + Send + Sync>) -> Self {
        Self { trust, clock }
    }
}

impl Admission for ExecIds {
    fn admitted(&self, id: &str, exp: u64) -> Result<(), Refusal> {
        exp_within_ceiling(exp, self.clock.now())?;
        let ledger = self.trust.ledger();
        let key = id_key(id);
        let busy = || Refusal::from(Code::HelperBusy).with_cause("ledger");
        if ledger.seen(&key).map_err(|_| busy())? {
            return Err(Code::BrokerRequestReplayed.into());
        }
        let record = Consumption {
            once: vec![key.clone()],
            until: exp.saturating_add(CLOCK_SKEW),
            task: None,
        };
        match ledger.commit(&record) {
            Ok(()) => Ok(()),
            // Another call took the id meanwhile: a replay. Anything else: the disk refused.
            Err(_) if ledger.seen(&key).unwrap_or(false) => Err(Code::BrokerRequestReplayed.into()),
            Err(_) => Err(busy()),
        }
    }

    fn release(&self, id: &str) {
        // A ledger that cannot be written keeps the id: the retry is then refused as a replay,
        // never run twice.
        let _ = self.trust.ledger().release(&id_key(id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ceiling_allows_the_clock_skew_and_not_a_second_more() {
        let now = 1_893_456_000;
        let edge = now + MAX_AHEAD + CLOCK_SKEW;
        assert!(exp_within_ceiling(edge, now).is_ok());
        let refused = exp_within_ceiling(edge + 1, now).unwrap_err();
        assert_eq!(
            (refused.code, refused.cause.as_deref()),
            (Code::BrokerRequestInvalid, Some("exp"))
        );
    }
}
