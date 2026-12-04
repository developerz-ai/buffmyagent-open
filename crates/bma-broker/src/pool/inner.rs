//! The pool's shared state and its bookkeeping: room per key, per org and per process, idle
//! pruning, and forgetting a closed entry. Every function here runs under the state lock.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bma_types::OrgId;
use tokio::sync::Notify;
use tokio::time::Instant;

use super::metrics::{Closed, Counters};
use super::{Bounds, Pooled, Scoped};

/// How often an acquire also prunes every other key's idle entries.
const SWEEP_EVERY: Duration = Duration::from_secs(1);

pub(super) struct Entry<C> {
    pub conn: C,
    pub created: Instant,
    pub idle_since: Instant,
}

pub(super) struct State<K, C> {
    pub idle: HashMap<K, Vec<Entry<C>>>,
    /// Entries per key: idle, in use and opening.
    pub live: HashMap<K, usize>,
    pub orgs: HashMap<OrgId, usize>,
    pub total: usize,
    pub waiting: HashMap<K, usize>,
    pub in_use: HashMap<u64, K>,
    pub doomed: HashSet<u64>,
    pub next_id: u64,
    pub swept: Instant,
}

pub(super) struct Inner<K, C> {
    pub bounds: Bounds,
    pub state: Mutex<State<K, C>>,
    pub notify: Notify,
    pub counters: Counters,
}

impl<K: Scoped, C: Pooled> Inner<K, C> {
    pub fn new(bounds: Bounds) -> Self {
        Self {
            bounds,
            state: Mutex::new(State {
                idle: HashMap::new(),
                live: HashMap::new(),
                orgs: HashMap::new(),
                total: 0,
                waiting: HashMap::new(),
                in_use: HashMap::new(),
                doomed: HashSet::new(),
                next_id: 0,
                swept: Instant::now(),
            }),
            notify: Notify::new(),
            counters: Counters::default(),
        }
    }

    pub fn lock(&self) -> MutexGuard<'_, State<K, C>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Closes idle entries of `key` past their idle time, their life, or closed by the peer;
    /// once a second, every key's.
    pub fn prune(&self, state: &mut State<K, C>, key: &K, now: Instant) {
        let keys: Vec<K> = if now.duration_since(state.swept) >= SWEEP_EVERY {
            state.swept = now;
            state.idle.keys().cloned().collect()
        } else {
            vec![key.clone()]
        };
        for key in keys {
            let Some(entries) = state.idle.get_mut(&key) else {
                continue;
            };
            let mut reasons = Vec::new();
            entries.retain(|entry| {
                let reason = self.expired(entry, now);
                reasons.extend(reason);
                reason.is_none()
            });
            for reason in reasons {
                self.forget(state, &key, reason);
            }
        }
    }

    fn expired(&self, entry: &Entry<C>, now: Instant) -> Option<Closed> {
        if self.past_life(entry.created, now) {
            Some(Closed::Life)
        } else if now.duration_since(entry.idle_since) >= self.bounds.idle {
            Some(Closed::Idle)
        } else if !entry.conn.is_open() {
            Some(Closed::Broken)
        } else {
            None
        }
    }

    pub fn past_life(&self, created: Instant, now: Instant) -> bool {
        self.bounds
            .max_life
            .is_some_and(|life| now.duration_since(created) >= life)
    }

    /// Counts a new entry of `key` when it fits: under its key's maximum, its org's cap and the
    /// ceiling. At the ceiling the oldest idle entry of another key is closed to make room.
    pub fn reserve(&self, state: &mut State<K, C>, key: &K) -> bool {
        let bounds = &self.bounds;
        let org = key.org();
        if count(&state.live, key) >= bounds.max_per_key
            || count(&state.orgs, &org) >= bounds.org_cap
        {
            return false;
        }
        if state.total >= bounds.ceiling && !self.evict_oldest(state, key) {
            return false;
        }
        *state.live.entry(key.clone()).or_default() += 1;
        *state.orgs.entry(org).or_default() += 1;
        state.total += 1;
        true
    }

    fn evict_oldest(&self, state: &mut State<K, C>, key: &K) -> bool {
        let victim = state
            .idle
            .iter()
            .filter(|(other, _)| *other != key)
            .flat_map(|(other, entries)| entries.iter().map(move |e| (e.idle_since, other)))
            .min_by_key(|(since, _)| *since)
            .map(|(_, other)| other.clone());
        let Some(victim) = victim else {
            return false;
        };
        if let Some(entries) = state.idle.get_mut(&victim) {
            // The oldest of a key is first: entries are pushed in release order.
            if !entries.is_empty() {
                entries.remove(0);
            }
        }
        self.forget(state, &victim, Closed::Ceiling);
        true
    }

    /// A lease id for an entry of `key` now in use.
    pub fn take_id(state: &mut State<K, C>, key: &K) -> u64 {
        let id = state.next_id;
        state.next_id += 1;
        state.in_use.insert(id, key.clone());
        id
    }

    /// Forgets one entry of `key`: its room is free again.
    pub fn forget(&self, state: &mut State<K, C>, key: &K, reason: Closed) {
        decrement(&mut state.live, key);
        decrement(&mut state.orgs, &key.org());
        state.total = state.total.saturating_sub(1);
        if state.idle.get(key).is_some_and(Vec::is_empty) {
            state.idle.remove(key);
        }
        self.counters.closed(reason);
    }
}

fn count<T: Eq + Hash>(map: &HashMap<T, usize>, key: &T) -> usize {
    map.get(key).copied().unwrap_or(0)
}

pub(super) fn decrement<T: Eq + Hash>(map: &mut HashMap<T, usize>, key: &T) {
    if let Some(count) = map.get_mut(key) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            map.remove(key);
        }
    }
}
