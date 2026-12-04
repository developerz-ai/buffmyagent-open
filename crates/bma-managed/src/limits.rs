//! The numbers of the managed vault (104/25), in one place. [`Limits::default`] is the spec's.

/// How long things are kept and how often the key service may be asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// How long a cached pointer may be reused for a secret without signed gates, in seconds
    /// (step 5: 5 s). A secret with signed gates is read conditionally on every call. `0` reads
    /// conditionally on every call for every secret.
    pub pointer_reuse_secs: u64,
    /// How long an unwrapped org key stays in memory, in seconds (step 2: 5 minutes).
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
    /// (1 day). Its marker is swept that long after it was written.
    pub once_max_ttl_secs: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            pointer_reuse_secs: 5,
            org_key_cache_secs: 300,
            unwraps_per_second: 20,
            org_unwrap_interval_secs: 10,
            candidate_ttl_secs: 600,
            activate_window_secs: 480,
            entry_max_age_secs: 30 * 86_400,
            entry_future_skew_secs: 86_400,
            once_max_ttl_secs: 86_400,
        }
    }
}

impl Limits {
    /// The age at which a `consumed/<org>/<nonce>` marker may be deleted: no entry that old is
    /// still taken by `seal`, whatever its `entered_at` says.
    #[must_use]
    pub fn consumed_horizon_secs(&self) -> u64 {
        self.entry_max_age_secs
            .saturating_add(self.entry_future_skew_secs)
    }
}
