//! The limits on org-key unwraps (104/25 step 8): 20 a second over all orgs, and one load of an
//! org's key per 10 s beyond the cache. A compromised app that walks every org's secrets is
//! slowed to a crawl here, and the refusals are counted for the alarm.
//!
//! Two things the per-org rule does not count, so that it refuses only a caller who is over it:
//!
//! - A load that failed. The org's 10 s start when its key was unwrapped ([`UnwrapLimiter::loaded`]),
//!   so one key service timeout does not lock an org out with no key in memory.
//! - A reload because `orgkeys/<org>` moved in the store (a rotation or a root re-wrap on another
//!   replica). Only a sidecar writes that object, and the one write the app can ask for, an org
//!   key rotation, is held to one per org per `rotate_interval_secs` by its lease (`rotate.rs`):
//!   the app cannot ask for these one by one. A writer that has to wrap under the key of the
//!   moment cannot wait 10 s for it. They still count toward the 20 a second.

use std::collections::HashMap;
use std::sync::Mutex;

use bma_types::{Code, OrgId};

use crate::limits::Limits;
use crate::locked;

/// The most orgs remembered before entries past their interval are dropped.
const PRUNE_AT: usize = 4096;

#[derive(Default)]
struct State {
    second: u64,
    used: u32,
    last: HashMap<OrgId, u64>,
}

/// See the module comment.
#[derive(Default)]
pub(crate) struct UnwrapLimiter(Mutex<State>);

impl UnwrapLimiter {
    /// Whether one load of `org`'s key, of `unwraps` root unwraps, may run at `now`. `moved`: the
    /// stored object is at another generation than the key in memory. An admitted load takes
    /// its unwraps from the second's twenty; the caller reports [`Self::loaded`] when it worked.
    pub(crate) fn admit(
        &self,
        org: OrgId,
        unwraps: u32,
        now: u64,
        limits: &Limits,
        moved: bool,
    ) -> Result<bool, Code> {
        let mut state = locked(&self.0)?;
        if state.second != now {
            state.second = now;
            state.used = 0;
        }
        let interval = limits.org_unwrap_interval_secs;
        let recent = !moved
            && state
                .last
                .get(&org)
                .is_some_and(|last| now < last.saturating_add(interval));
        if recent || state.used.saturating_add(unwraps) > limits.unwraps_per_second {
            return Ok(false);
        }
        state.used += unwraps;
        Ok(true)
    }

    /// `org`'s key was unwrapped at `now`: its next load beyond the cache waits the interval.
    pub(crate) fn loaded(&self, org: OrgId, now: u64, limits: &Limits) -> Result<(), Code> {
        let mut state = locked(&self.0)?;
        if state.last.len() >= PRUNE_AT {
            let interval = limits.org_unwrap_interval_secs;
            state
                .last
                .retain(|_, last| now < last.saturating_add(interval));
        }
        state.last.insert(org, now);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A load that is admitted and works.
    fn load(limiter: &UnwrapLimiter, org: u128, unwraps: u32, now: u64) -> bool {
        let (org, limits) = (OrgId::from_u128(org), Limits::default());
        let admitted = limiter.admit(org, unwraps, now, &limits, false).unwrap();
        if admitted {
            limiter.loaded(org, now, &limits).unwrap();
        }
        admitted
    }

    #[test]
    fn twenty_a_second_and_one_per_org_per_ten_seconds() {
        let limiter = UnwrapLimiter::default();
        assert!(load(&limiter, 1, 1, 100));
        assert!(!load(&limiter, 1, 1, 109));
        assert!(load(&limiter, 1, 1, 110));
        // 19 more orgs fit into second 110, the next does not, and a refusal uses nothing.
        for n in 2..=20 {
            assert!(load(&limiter, n, 1, 110), "{n}");
        }
        assert!(!load(&limiter, 21, 1, 110));
        assert!(load(&limiter, 21, 2, 111));
        // A load of two unwraps takes two of the second's twenty.
        for n in 22..=39 {
            assert!(load(&limiter, n, 1, 111), "{n}");
        }
        assert!(!load(&limiter, 40, 1, 111));
    }

    #[test]
    fn a_failed_load_and_a_moved_object_do_not_start_or_wait_the_ten_seconds() {
        let limiter = UnwrapLimiter::default();
        let (org, limits) = (OrgId::from_u128(1), Limits::default());
        // Admitted, then the unwrap failed: nothing was recorded, the next try is admitted.
        assert!(limiter.admit(org, 1, 100, &limits, false).unwrap());
        assert!(limiter.admit(org, 1, 101, &limits, false).unwrap());
        limiter.loaded(org, 101, &limits).unwrap();
        assert!(!limiter.admit(org, 1, 102, &limits, false).unwrap());
        // The stored object moved: admitted inside the interval, counted in the second.
        assert!(limiter.admit(org, 1, 102, &limits, true).unwrap());
        for _ in 0..19 {
            assert!(limiter.admit(org, 1, 102, &limits, true).unwrap());
        }
        assert!(!limiter.admit(org, 1, 102, &limits, true).unwrap());
    }
}
