//! External values, cached in memory because vendor APIs rate limit: 60 seconds per item
//! version, at most 256 entries, zeroized when evicted (the broker's `SecretBytes` zeroizes on
//! drop). `evict_all` serves `secret.evict` and the kill switch. Values we hold (`bma://`) are
//! never cached: they are opened for the call and dropped with it.
//!
//! The cache locks inside, for one lookup or one store at a time: an executor shares one cache
//! between concurrent calls, and a vendor fetch (a child process, up to 10 s) runs with no lock
//! held, so one slow source never stalls another call. Two calls that miss the same entry at
//! once both fetch it; the second store replaces the first.
//!
//! An evict while a fetch is in flight wins (review round 3, R3-5): each item has an eviction
//! generation, read before the fetch ([`Cache::stamp`]); a store whose items moved since
//! ([`Cache::put_unless_evicted`]) is dropped, so a call after the evict never reads the old value.

// The browser build has no vendor source, so nothing is stored in or read from the cache there.
#![cfg_attr(target_arch = "wasm32", allow(dead_code))]

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use bma_broker::SecretBytes;
use bma_types::ItemId;
use bma_vault::ItemAddress;
use bma_vault::format::sha256_hex;

use crate::keyring::SealedItem;

/// How long an external value is kept, in seconds.
pub const TTL_SECONDS: u64 = 60;
/// The most entries kept.
pub const MAX_ENTRIES: usize = 256;
/// The most items whose eviction generation is kept; past it every generation moves at once.
const MAX_GENERATIONS: usize = 4096;

/// The executor's clock, in Unix seconds. Tests drive a fake one.
pub trait Clock {
    /// Now.
    fn now(&self) -> u64;
}

/// What a cached value belongs to: the org, item and version, and the exact ciphertext that was
/// authenticated and opened, and the same for the adapter item whose token fetched it. Another
/// ciphertext under the same ids, or another adapter version, is another entry: a rotated or
/// withdrawn adapter token is never bypassed by a cached value.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CacheKey {
    /// Org, item and version.
    pub address: ItemAddress,
    /// SHA-256 of the item ciphertext, lowercase hex.
    pub ciphertext_sha256: String,
    /// The adapter item's address and ciphertext hash, for an external value.
    pub adapter: Option<(ItemAddress, String)>,
}

impl CacheKey {
    /// The key of a sealed item.
    #[must_use]
    pub fn of(item: &SealedItem) -> Self {
        Self {
            address: item.address,
            ciphertext_sha256: sha256_hex(&item.ciphertext),
            adapter: None,
        }
    }

    /// This key, for the value fetched with `adapter`'s token.
    #[must_use]
    pub fn with_adapter(mut self, adapter: &SealedItem) -> Self {
        self.adapter = Some((adapter.address, sha256_hex(&adapter.ciphertext)));
        self
    }
}

struct Entry {
    value: SecretBytes,
    stored_at: u64,
}

/// The eviction generations a store was stamped with before its fetch: everything's, the item's
/// and its adapter's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp(u64, u64, u64);

#[derive(Default)]
struct Generations {
    all: u64,
    items: HashMap<ItemId, u64>,
}

impl Generations {
    fn stamp(&self, key: &CacheKey) -> Stamp {
        let of = |item: ItemId| self.items.get(&item).copied().unwrap_or(0);
        let adapter = key
            .adapter
            .as_ref()
            .map_or(0, |(adapter, _)| of(adapter.item));
        Stamp(self.all, of(key.address.item), adapter)
    }

    fn evict(&mut self, item: ItemId) {
        if self.items.len() >= MAX_GENERATIONS && !self.items.contains_key(&item) {
            self.items.clear();
            self.all += 1;
        }
        *self.items.entry(item).or_default() += 1;
    }
}

/// The cache, keyed by [`CacheKey`]. Shared by reference: every method takes `&self`.
#[derive(Default)]
pub struct Cache {
    entries: Mutex<HashMap<CacheKey, Entry>>,
    generations: Mutex<Generations>,
}

impl Cache {
    /// An empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The table. A panic while it was held leaves whole entries behind (every change is one
    /// `HashMap` call), so a poisoned lock is still a consistent table.
    fn entries(&self) -> MutexGuard<'_, HashMap<CacheKey, Entry>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A copy of a live entry, or nothing. An expired entry is dropped, and so zeroized, here.
    #[allow(clippy::disallowed_methods)] // A resolver crate: copies a cached value out.
    pub(crate) fn get(&self, key: &CacheKey, now: u64) -> Option<SecretBytes> {
        let mut entries = self.entries();
        let live = entries.get(key).is_some_and(|entry| {
            now.saturating_sub(entry.stored_at) < TTL_SECONDS && now >= entry.stored_at
        });
        if !live {
            entries.remove(key);
            return None;
        }
        let bytes = entries.get(key)?.value.expose().to_vec();
        Some(SecretBytes::new(bytes))
    }

    fn generations(&self) -> MutexGuard<'_, Generations> {
        self.generations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The eviction generations of `key`'s items, read before its value is fetched.
    #[must_use]
    pub fn stamp(&self, key: &CacheKey) -> Stamp {
        self.generations().stamp(key)
    }

    /// [`Cache::put`], unless an item of `key` was evicted since `stamp` was read.
    pub(crate) fn put_unless_evicted(
        &self,
        key: CacheKey,
        value: &SecretBytes,
        now: u64,
        stamp: Stamp,
    ) {
        // Held across the store: an evict cannot slip between the check and the insert.
        let generations = self.generations();
        if generations.stamp(&key) == stamp {
            self.put(key, value, now);
        }
    }

    /// Stores a value, first dropping expired entries and then the oldest when full.
    #[allow(clippy::disallowed_methods)] // A resolver crate: keeps its own copy of a value.
    pub(crate) fn put(&self, key: CacheKey, value: &SecretBytes, now: u64) {
        let value = SecretBytes::new(value.expose().to_vec());
        let mut entries = self.entries();
        entries.retain(|_, entry| {
            now.saturating_sub(entry.stored_at) < TTL_SECONDS && now >= entry.stored_at
        });
        while entries.len() >= MAX_ENTRIES {
            let oldest = entries
                .iter()
                .min_by_key(|(_, entry)| entry.stored_at)
                .map(|(key, _)| key.clone());
            match oldest {
                Some(oldest) => entries.remove(&oldest),
                None => break,
            };
        }
        entries.insert(
            key,
            Entry {
                value,
                stored_at: now,
            },
        );
    }

    /// Drops one item's entries, and every value fetched with it as the adapter (`secret.evict`).
    pub fn evict(&self, item: ItemId) {
        let mut generations = self.generations();
        generations.evict(item);
        self.entries().retain(|key, _| {
            key.address.item != item
                && key
                    .adapter
                    .as_ref()
                    .is_none_or(|(adapter, _)| adapter.item != item)
        });
    }

    /// Drops everything (the kill switch).
    pub fn evict_all(&self) {
        let mut generations = self.generations();
        generations.items.clear();
        generations.all += 1;
        self.entries().clear();
    }

    /// How many entries are held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries().len()
    }

    /// True when nothing is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries().is_empty()
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)] // Reads the values it cached.
mod tests {
    use bma_types::OrgId;

    use super::*;

    fn key(item: u128, version: u64, ciphertext: &str) -> CacheKey {
        CacheKey {
            address: ItemAddress {
                org: OrgId::from_u128(1),
                item: ItemId::from_u128(item),
                version,
            },
            ciphertext_sha256: ciphertext.to_owned(),
            adapter: None,
        }
    }

    fn value(byte: u8) -> SecretBytes {
        SecretBytes::new(vec![byte; 8])
    }

    #[test]
    fn full_drops_the_oldest_and_expired_entries_go_first() {
        let cache = Cache::new();
        for n in 0..300u64 {
            cache.put(key(u128::from(n), 1, "c"), &value(1), 1_000 + n / 10);
        }
        assert_eq!(cache.len(), MAX_ENTRIES);
        // The first entries, stored earliest, were the ones dropped.
        assert!(cache.get(&key(0, 1, "c"), 1_030).is_none());
        assert!(cache.get(&key(299, 1, "c"), 1_030).is_some());
        // Once every entry has expired, the next store finds the cache empty.
        cache.put(key(999, 1, "c"), &value(2), 1_000 + TTL_SECONDS + 30);
        assert_eq!(cache.len(), 1);
        // A clock that went backwards does not serve an entry from the future.
        assert!(cache.get(&key(999, 1, "c"), 1_000).is_none());
        // Another version, or another ciphertext under the same ids, is another entry.
        cache.put(key(5, 1, "c"), &value(3), 2_000);
        assert!(cache.get(&key(5, 2, "c"), 2_000).is_none());
        assert!(cache.get(&key(5, 1, "forged"), 2_000).is_none());
        assert_eq!(cache.get(&key(5, 1, "c"), 2_000).unwrap().expose(), [3; 8]);
    }
}
