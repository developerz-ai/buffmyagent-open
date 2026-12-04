//! Counters the sidecar exports. Plain atomics: no label ever carries an org, a secret or a value.

use std::sync::atomic::{AtomicU64, Ordering};

macro_rules! metrics {
    ($( $(#[$doc:meta])+ $name:ident, )+) => {
        /// The vault's counters, since it was made.
        #[derive(Debug, Default)]
        pub(crate) struct Metrics {
            $( pub(crate) $name: AtomicU64, )+
        }

        /// A reading of every counter.
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct MetricsSnapshot {
            $( $(#[$doc])+ pub $name: u64, )+
        }

        impl Metrics {
            pub(crate) fn snapshot(&self) -> MetricsSnapshot {
                MetricsSnapshot {
                    $( $name: self.$name.load(Ordering::Relaxed), )+
                }
            }
        }
    };
}

metrics! {
    /// Org keys unwrapped by the root (step 8's volume).
    org_key_unwraps,
    /// Org-key loads refused by the rate limits: the alarm counter of step 8.
    rate_limited,
    /// Org keys served from memory.
    org_key_cache_hits,
    /// Org keys re-wrapped under a newer root version (step 11).
    root_rewraps,
    /// Pointer reads that went to the key store, conditional or not.
    pointer_reads,
    /// Pointers reused from memory inside the reuse window.
    pointer_cache_hits,
    /// Data keys served from memory, under the pointer generation they were read with.
    data_key_cache_hits,
    /// Envelopes opened for a call.
    opens,
    /// Envelopes refused because they are not the active version.
    revoked,
    /// Envelopes sealed (entries, regates, token sets).
    seals,
    /// Pointer swaps won by `activate`.
    activations,
    /// Secrets destroyed.
    destroys,
    /// Key store objects the sweep deleted.
    swept,
    /// Names the sweep found under its prefixes that are not valid object names: left alone.
    sweep_foreign,
    /// Candidates the sweep fenced before deleting them: no `activate` can name them any more.
    sweep_fenced,
    /// Pointers the sweep read from the key store: those whose listed generation it did not know.
    sweep_pointer_reads,
    /// A gauge, read when asked: orgs whose key is in memory now.
    org_keys_in_memory,
    /// A gauge, read when asked: data keys in memory now.
    data_keys_in_memory,
}

pub(crate) fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn add(counter: &AtomicU64, n: u64) {
    counter.fetch_add(n, Ordering::Relaxed);
}
