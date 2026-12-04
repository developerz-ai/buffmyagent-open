//! The limits on org-key unwraps (104/25 step 8): 20 a second over all orgs, and one load of an
//! org's key per 10 s beyond the cache. A compromised app that walks every org's secrets is
//! slowed to a crawl here, and the refusals are counted for the alarm.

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
    /// Whether one load of `org`'s key, of `unwraps` root unwraps, may run at `now`. A load that
    /// is admitted is counted.
    pub(crate) fn admit(
        &self,
        org: OrgId,
        unwraps: u32,
        now: u64,
        limits: &Limits,
    ) -> Result<bool, Code> {
        let mut state = locked(&self.0)?;
        if state.second != now {
            state.second = now;
            state.used = 0;
        }
        let interval = limits.org_unwrap_interval_secs;
        let recent = state
            .last
            .get(&org)
            .is_some_and(|last| now < last.saturating_add(interval));
        if recent || state.used.saturating_add(unwraps) > limits.unwraps_per_second {
            return Ok(false);
        }
        state.used += unwraps;
        if state.last.len() >= PRUNE_AT {
            state
                .last
                .retain(|_, last| now < last.saturating_add(interval));
        }
        state.last.insert(org, now);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn twenty_a_second_and_one_per_org_per_ten_seconds() {
        let limiter = UnwrapLimiter::default();
        let limits = Limits::default();
        let org = OrgId::from_u128;
        assert!(limiter.admit(org(1), 1, 100, &limits).unwrap());
        assert!(!limiter.admit(org(1), 1, 109, &limits).unwrap());
        assert!(limiter.admit(org(1), 1, 110, &limits).unwrap());
        // 19 more orgs fit into second 110, the next does not, and a refusal uses nothing.
        for n in 2..=20 {
            assert!(limiter.admit(org(n), 1, 110, &limits).unwrap(), "{n}");
        }
        assert!(!limiter.admit(org(21), 1, 110, &limits).unwrap());
        assert!(limiter.admit(org(21), 2, 111, &limits).unwrap());
        // A load of two unwraps takes two of the second's twenty.
        for n in 22..=39 {
            assert!(limiter.admit(org(n), 1, 111, &limits).unwrap(), "{n}");
        }
        assert!(!limiter.admit(org(40), 1, 111, &limits).unwrap());
    }
}
