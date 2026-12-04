//! The numbers of the managed vault (104/25), in one place. [`Limits::default`] is the spec's,
//! with the pointer read on every call: the spec's 5 s of pointer reuse is an allowance an
//! embedder may take, not what a vault does unasked.

use bma_keysvc::MAX_PAGE;

/// Why a set of limits is refused: the rule it breaks. A vault is never built on such a set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the managed vault's limits break rule `{0}`")]
pub struct InvalidLimits(pub &'static str);

/// How long things are kept and how often the key service may be asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// How long a cached pointer may be reused for a secret without signed gates, in seconds
    /// (step 5 allows up to 5 s). A secret with signed gates is read conditionally on every call.
    /// `0`, the default, reads conditionally on every call for every secret: with anything else
    /// a warm replica still opens a retired envelope for that long, which includes the envelope
    /// from before signed gates were turned on.
    pub pointer_reuse_secs: u64,
    /// How long an unwrapped org key, and an unwrapped data key beside its pointer, stays in
    /// memory, in seconds (step 2: 5 minutes).
    pub org_key_cache_secs: u64,
    /// Org-key unwraps per second, all orgs together (step 8: 20).
    pub unwraps_per_second: u32,
    /// The least time between two loads of one org's key beyond the cache, in seconds (step 8:
    /// 1 per org per 10 s).
    pub org_unwrap_interval_secs: u64,
    /// The age at which the sweep deletes a data key object the pointer does not name, in seconds
    /// (step 4: 10 minutes).
    pub candidate_ttl_secs: u64,
    /// The oldest candidate `activate` still takes, in seconds. Shorter than
    /// [`Self::candidate_ttl_secs`], so the sweep never deletes a key an activation is about to
    /// name: the gap (2 minutes) covers the activation's own time and the replicas' clock skew.
    pub activate_window_secs: u64,
    /// The oldest entry `seal` takes, by its `entered_at`, in seconds (30 days).
    pub entry_max_age_secs: u64,
    /// How far in the future an entry's `entered_at` may be, in seconds (1 day): a person's clock
    /// is not ours.
    pub entry_future_skew_secs: u64,
    /// The longest life of a single-use nonce (an approval, a released call id), in seconds
    /// (1 day): `consume_once` takes no `exp` further away.
    pub once_max_ttl_secs: u64,
    /// How long past its stored expiry a single-use marker, a consumed entry or an expired lease
    /// is kept, in seconds (5 minutes): the 120 s of clock skew an approval proof is given
    /// (`bma_approval::ledger::CLOCK_SKEW`) plus 3 minutes. Two replicas whose clocks differ by
    /// less than this never disagree on whether a spent nonce may be forgotten.
    pub clock_margin_secs: u64,
    /// The least time between two rotations of one org's key, in seconds (5 minutes): how long
    /// the lease `locks/<org>/rotate` is kept after a rotation finished. A rotation makes every
    /// other replica load the org's key again outside the per-org unwrap rule, so the app may
    /// not ask for them one after the other.
    pub rotate_interval_secs: u64,
    /// Objects per listing page the sweep reads (1 to `bma_keysvc::MAX_PAGE`: 1000).
    pub sweep_page_size: usize,
    /// Pages the sweep reads per prefix in one run (10). The next run goes on from where this
    /// one stopped, so a store of any size is swept in bounded memory and time per run.
    pub sweep_pages: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            pointer_reuse_secs: 0,
            org_key_cache_secs: 300,
            unwraps_per_second: 20,
            org_unwrap_interval_secs: 10,
            candidate_ttl_secs: 600,
            activate_window_secs: 480,
            entry_max_age_secs: 30 * 86_400,
            entry_future_skew_secs: 86_400,
            once_max_ttl_secs: 86_400,
            clock_margin_secs: 300,
            rotate_interval_secs: 300,
            sweep_page_size: 1000,
            sweep_pages: 10,
        }
    }
}

impl Limits {
    /// Checks the relations the vault's fences rest on.
    ///
    /// # Errors
    ///
    /// [`InvalidLimits`] naming the first rule broken.
    pub fn validate(&self) -> Result<(), InvalidLimits> {
        let rules = [
            // The sweep deletes at `candidate_ttl_secs`; `activate` must stop taking a candidate
            // before that.
            (
                "activate_window_secs < candidate_ttl_secs",
                self.activate_window_secs < self.candidate_ttl_secs,
            ),
            // A marker must outlive every proof that could still be taken on a slower clock.
            (
                "clock_margin_secs >= 120",
                self.clock_margin_secs >= bma_approval::ledger::CLOCK_SKEW,
            ),
            ("once_max_ttl_secs >= 1", self.once_max_ttl_secs >= 1),
            // A load during a rotation unwraps two keys.
            ("unwraps_per_second >= 2", self.unwraps_per_second >= 2),
            (
                "sweep_page_size in 1..=1000",
                (1..=MAX_PAGE).contains(&self.sweep_page_size),
            ),
            ("sweep_pages >= 1", self.sweep_pages >= 1),
        ];
        match rules.iter().find(|(_, holds)| !holds) {
            Some((rule, _)) => Err(InvalidLimits(rule)),
            None => Ok(()),
        }
    }

    /// How long after it was written a `consumed/<org>/<nonce>` marker is first read by the
    /// sweep. What deletes it is the `entered_at` it stores: see [`Self::entry_dead`].
    #[must_use]
    pub fn consumed_horizon_secs(&self) -> u64 {
        self.entry_max_age_secs
            .saturating_add(self.entry_future_skew_secs)
            .saturating_add(self.clock_margin_secs)
    }

    /// How long after it was written an `approvals/…` or `released/…` marker is first read by
    /// the sweep. What deletes it is the `exp` it stores: see [`Self::nonce_dead`].
    #[must_use]
    pub fn once_horizon_secs(&self) -> u64 {
        self.once_max_ttl_secs
            .saturating_add(self.clock_margin_secs)
    }

    /// Whether `seal` refuses an entry typed at `entered_at` as too old at `now`.
    #[must_use]
    pub fn entry_expired(&self, entered_at: u64, now: u64) -> bool {
        now > entered_at.saturating_add(self.entry_max_age_secs)
    }

    /// Whether the marker of an entry typed at `entered_at` may be deleted at `now`: `seal`
    /// refuses the entry on any clock up to `clock_margin_secs` behind this one. The same
    /// comparison as [`Self::entry_expired`], the margin later.
    #[must_use]
    pub fn entry_dead(&self, entered_at: u64, now: u64) -> bool {
        self.entry_expired(entered_at.saturating_add(self.clock_margin_secs), now)
    }

    /// Whether a nonce that expires at `exp` is refused as expired at `now`.
    #[must_use]
    pub fn nonce_expired(exp: u64, now: u64) -> bool {
        now >= exp
    }

    /// Whether the marker of a nonce that expires at `exp` may be deleted at `now`: the nonce is
    /// refused on any clock up to `clock_margin_secs` behind this one. The same comparison as
    /// [`Self::nonce_expired`], the margin later.
    #[must_use]
    pub fn nonce_dead(&self, exp: u64, now: u64) -> bool {
        Self::nonce_expired(exp.saturating_add(self.clock_margin_secs), now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_is_valid_and_each_broken_rule_is_named() {
        let default = Limits::default();
        assert_eq!(default.validate(), Ok(()));
        assert_eq!(default.pointer_reuse_secs, 0);
        let broken = [
            Limits {
                activate_window_secs: default.candidate_ttl_secs,
                ..default
            },
            Limits {
                clock_margin_secs: 119,
                ..default
            },
            Limits {
                once_max_ttl_secs: 0,
                ..default
            },
            Limits {
                unwraps_per_second: 1,
                ..default
            },
            Limits {
                sweep_page_size: 1001,
                ..default
            },
            Limits {
                sweep_pages: 0,
                ..default
            },
        ];
        for limits in broken {
            assert!(limits.validate().is_err(), "{limits:?}");
        }
    }

    #[test]
    fn a_marker_dies_the_margin_after_its_nonce_or_entry_does_by_the_same_comparison() {
        let limits = Limits::default();
        let margin = limits.clock_margin_secs;
        // A nonce is refused from `exp` on; its marker goes from `exp + margin` on.
        assert!(!Limits::nonce_expired(1000, 999) && Limits::nonce_expired(1000, 1000));
        assert!(!limits.nonce_dead(1000, 999 + margin) && limits.nonce_dead(1000, 1000 + margin));
        // An entry is refused after `entered_at + max age`; its marker goes the margin after.
        let last = 1000 + limits.entry_max_age_secs;
        assert!(!limits.entry_expired(1000, last) && limits.entry_expired(1000, last + 1));
        assert!(!limits.entry_dead(1000, last + margin));
        assert!(limits.entry_dead(1000, last + margin + 1));
    }
}
