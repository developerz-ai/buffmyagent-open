//! Budgets (slice 22, step 3): token buckets, constant work per call.
//!
//! | Bucket | Key | Default |
//! |---|---|---|
//! | Org and host | org, registrable domain | 10 per second, burst 40; a new free org to a domain with no preset 2 per second, burst 10 |
//! | Host, all orgs | registrable domain, source address | 50 per second, burst 50 |
//! | Fair share | the host bucket split across the orgs using it | |
//!
//! The fair share is deficit round robin without a queue: the host's refill is credited to every
//! org active on it in the last second in equal parts (one running sum, read on each call), and
//! an org spends only its own credit. One org flooding a host waits on its own share; the others
//! keep theirs. ASSUMPTION on every number: starting points, published, tuned from staging.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use bma_types::{Code, OrgId};

/// A rate: tokens per second and the most a bucket holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rate {
    /// Tokens added per second, 1 to [`MAX_PER_SEC`].
    pub per_sec: u32,
    /// The most tokens held, 1 to [`MAX_BURST`].
    pub burst: u32,
}

/// The highest rate a table may set.
pub const MAX_PER_SEC: u32 = 10_000;
/// The largest burst a table may set.
pub const MAX_BURST: u32 = 100_000;
/// The most orgs, domains or hosts one table names.
pub const MAX_TABLE_ROWS: usize = 100_000;

/// Org and host, by default.
pub const ORG_DEFAULT: Rate = Rate {
    per_sec: 10,
    burst: 40,
};
/// A new free org to a domain with no preset.
pub const NEW_ORG_UNKNOWN_HOST: Rate = Rate {
    per_sec: 2,
    burst: 10,
};
/// Host, all orgs, per source address, by default.
pub const HOST_DEFAULT: Rate = Rate {
    per_sec: 50,
    burst: 50,
};

impl Rate {
    fn valid(self) -> bool {
        (1..=MAX_PER_SEC).contains(&self.per_sec) && (1..=MAX_BURST).contains(&self.burst)
    }
}

/// What the app says about one org.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrgBudget {
    /// The org and host rate, from the plan and 106's numbers; `None`: [`ORG_DEFAULT`].
    pub rate: Option<Rate>,
    /// A new free org: [`NEW_ORG_UNKNOWN_HOST`] to a domain not in [`Budgets::known`].
    pub new_free: bool,
}

/// The budget table, replaced whole by `PUT /v1/egress/budgets`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Budgets {
    /// Per org.
    pub orgs: HashMap<OrgId, OrgBudget>,
    /// Registrable domains a preset names: not unknown to a new free org.
    pub known: HashSet<String>,
    /// Host, all orgs, per registrable domain; else [`HOST_DEFAULT`].
    pub hosts: HashMap<String, Rate>,
}

impl Budgets {
    /// Checks every rate and the table's size.
    ///
    /// # Errors
    ///
    /// [`Code::BrokerRequestInvalid`].
    pub fn validate(&self) -> Result<(), Code> {
        let rows = [self.orgs.len(), self.known.len(), self.hosts.len()];
        let rates_ok = self.orgs.values().filter_map(|o| o.rate).all(Rate::valid)
            && self.hosts.values().copied().all(Rate::valid);
        if rows.iter().any(|n| *n > MAX_TABLE_ROWS) || !rates_ok {
            return Err(Code::BrokerRequestInvalid);
        }
        Ok(())
    }

    /// The org and host rate of `org` to `domain`.
    #[must_use]
    pub fn org_rate(&self, org: OrgId, domain: &str) -> Rate {
        let budget = self.orgs.get(&org);
        let rate = budget.and_then(|b| b.rate).unwrap_or(ORG_DEFAULT);
        if budget.is_some_and(|b| b.new_free) && !self.known.contains(domain) {
            return Rate {
                per_sec: rate.per_sec.min(NEW_ORG_UNKNOWN_HOST.per_sec),
                burst: rate.burst.min(NEW_ORG_UNKNOWN_HOST.burst),
            };
        }
        rate
    }

    /// The host rate of `domain`, all orgs.
    #[must_use]
    pub fn host_rate(&self, domain: &str) -> Rate {
        self.hosts.get(domain).copied().unwrap_or(HOST_DEFAULT)
    }
}

/// One org's bucket to one domain, and the window the domain closed it for.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Bucket {
    tokens: f64,
    at: Duration,
    /// Closed by the upstream (`Retry-After`, or the org's health tripped) until then.
    pub closed_until: Duration,
    /// Last call, for pruning.
    pub seen: Duration,
}

impl Bucket {
    pub(crate) fn new(rate: Rate, now: Duration) -> Self {
        Self {
            tokens: f64::from(rate.burst),
            at: now,
            closed_until: Duration::ZERO,
            seen: now,
        }
    }

    /// Refills for the time since the last call, then answers the wait for one token.
    pub(crate) fn wait(&mut self, rate: Rate, now: Duration) -> Duration {
        let elapsed = now.saturating_sub(self.at).as_secs_f64();
        self.tokens = (self.tokens + elapsed * f64::from(rate.per_sec)).min(f64::from(rate.burst));
        self.at = self.at.max(now);
        self.seen = now;
        short_of(self.tokens, f64::from(rate.per_sec))
    }

    /// Takes one token, reserving a future one when none is there.
    pub(crate) fn take(&mut self) {
        self.tokens -= 1.0;
    }
}

/// How long until `tokens` reaches one at `per_sec`.
fn short_of(tokens: f64, per_sec: f64) -> Duration {
    if tokens >= 1.0 {
        return Duration::ZERO;
    }
    Duration::try_from_secs_f64((1.0 - tokens) / per_sec.max(f64::MIN_POSITIVE))
        .unwrap_or(Duration::MAX)
}

/// An org counts as active on a host for this long after its last call.
pub(crate) const ACTIVE_FOR: Duration = Duration::from_secs(1);
/// A share or bucket unused for this long is dropped.
pub(crate) const IDLE_DROP: Duration = Duration::from_secs(600);

/// One org's share of a host lane.
#[derive(Clone, Copy, Debug)]
struct Share {
    deficit: f64,
    mark: f64,
    seen: Duration,
    counted: bool,
}

/// The host bucket of one (domain, source address), shared fairly by the orgs on it.
#[derive(Debug, Default)]
pub(crate) struct Lane {
    /// Credit each active org has received since the lane began.
    credit: f64,
    at: Duration,
    active: usize,
    swept: Duration,
    shares: HashMap<OrgId, Share>,
    pub seen: Duration,
}

impl Lane {
    /// Brings the running credit to `now`, and once a second recounts the active orgs and drops
    /// idle ones: constant work per call, amortized.
    fn advance(&mut self, rate: Rate, now: Duration) {
        let elapsed = now.saturating_sub(self.at).as_secs_f64();
        self.credit += elapsed * f64::from(rate.per_sec) / self.active.max(1) as f64;
        self.at = self.at.max(now);
        self.seen = now;
        if now.saturating_sub(self.swept) < ACTIVE_FOR {
            return;
        }
        self.swept = now;
        self.shares
            .retain(|_, share| now.saturating_sub(share.seen) < IDLE_DROP);
        let mut active = 0;
        for share in self.shares.values_mut() {
            share.counted = now.saturating_sub(share.seen) < ACTIVE_FOR;
            active += usize::from(share.counted);
        }
        self.active = active;
    }

    /// The wait before `org` may send one more request to this lane.
    pub(crate) fn wait(&mut self, org: OrgId, rate: Rate, now: Duration) -> Duration {
        self.advance(rate, now);
        let credit = self.credit;
        let share = self.shares.entry(org).or_insert(Share {
            deficit: f64::from(rate.burst),
            mark: credit,
            seen: now,
            counted: false,
        });
        if !share.counted {
            share.counted = true;
            self.active += 1;
        }
        let active = self.active.max(1) as f64;
        let cap = (f64::from(rate.burst) / active).max(1.0);
        share.deficit = (share.deficit + (credit - share.mark)).min(cap);
        share.mark = credit;
        share.seen = now;
        short_of(share.deficit, f64::from(rate.per_sec) / active)
    }

    /// Spends one of `org`'s credits ([`Lane::wait`] ran first).
    pub(crate) fn take(&mut self, org: OrgId) {
        if let Some(share) = self.shares.get_mut(&org) {
            share.deficit -= 1.0;
        }
    }
}
