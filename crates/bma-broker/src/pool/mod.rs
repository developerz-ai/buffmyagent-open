//! One generic keyed pool (plan 104 slice 19). Two callers share an entry only when their keys
//! are equal ([`key`]). Every pool is bounded ([`Bounds`]): a full one makes a caller wait at most
//! the acquire time, then refuses with a retry time. Nothing queues without bound.
//!
//! [`Pool::acquire`] hands out a [`Lease`] and the entry itself. The caller gives the entry back
//! with [`Lease::release`] when it may be reused; dropping the lease without it closes the entry.
//! [`Pool::drain`] closes idle entries at once and marks in-use ones to close on release.

mod bounds;
mod breaker;
mod http;
mod inner;
mod key;
mod lease;
mod metrics;

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

pub use bounds::{Bounds, Site};
pub use breaker::{Admit, BreakerConfig, Breakers, ManualClock, Monotonic, SystemMonotonic};
pub(crate) use http::Held;
pub use http::{HttpPool, PIN_FOR};
pub use key::{DrainScope, HttpKey, HttpScope, ProxyKey, Scoped, SecretVersion};
pub use metrics::{Closed, Snapshot};

use inner::Inner;
use lease::Waiting;

/// An entry a pool can hold.
pub trait Pooled: Send + 'static {
    /// False once the entry can no longer be used (its peer closed it).
    fn is_open(&self) -> bool {
        true
    }
}

/// Why an acquire failed.
#[derive(Debug, PartialEq, Eq)]
pub enum Acquire<E> {
    /// The pool stayed full for the acquire wait, or too many callers already wait.
    Full {
        /// When to try again.
        retry_after: Duration,
    },
    /// Opening a new entry failed.
    Open(E),
}

/// A keyed, bounded pool of `C` by `K`.
pub struct Pool<K, C> {
    inner: Arc<Inner<K, C>>,
}

impl<K, C> Clone for Pool<K, C> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

/// An entry checked out of a pool.
pub struct Checkout<K: Scoped, C: Pooled> {
    /// Gives the entry back.
    pub lease: Lease<K, C>,
    /// The entry.
    pub conn: C,
    /// It was used before: the caller resets what a session may carry.
    pub reused: bool,
}

/// The right to hold one entry of a key. Dropped without [`Lease::release`], the entry is
/// closed and its room given back.
pub struct Lease<K: Scoped, C: Pooled> {
    inner: Arc<Inner<K, C>>,
    key: K,
    id: u64,
    created: Instant,
    released: bool,
}

impl<K: Scoped, C: Pooled> Pool<K, C> {
    /// An empty pool within `bounds`.
    #[must_use]
    pub fn new(bounds: Bounds) -> Self {
        Self {
            inner: Arc::new(Inner::new(bounds)),
        }
    }

    /// The bounds.
    #[must_use]
    pub fn bounds(&self) -> Bounds {
        self.inner.bounds
    }

    /// An idle entry of `key`, or room for a new one opened with `open`, waiting at most the
    /// acquire time for either.
    ///
    /// # Errors
    ///
    /// [`Acquire::Full`] when no room came in time, [`Acquire::Open`] when `open` failed.
    pub async fn acquire<F, Fut, E>(&self, key: K, open: F) -> Result<Checkout<K, C>, Acquire<E>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<C, E>>,
    {
        let wait = self.inner.bounds.acquire_wait;
        let full = || Acquire::Full { retry_after: wait };
        let deadline = Instant::now() + wait;
        let mut waiting = Waiting {
            inner: &self.inner,
            key: &key,
            counted: false,
        };
        let lease = loop {
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match self.try_take(&key, &mut waiting) {
                Take::Idle(lease, conn) => {
                    return Ok(Checkout {
                        lease,
                        conn,
                        reused: true,
                    });
                }
                Take::Room(lease) => break lease,
                Take::Full => {}
                Take::Refused => return Err(full()),
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                self.inner.counters.timeout();
                return Err(full());
            }
        };
        drop(waiting);
        // A failed or abandoned open drops the lease, which gives the room back.
        let conn = open().await.map_err(Acquire::Open)?;
        self.inner.counters.opened();
        Ok(Checkout {
            lease,
            conn,
            reused: false,
        })
    }

    /// One look under the lock: an idle entry, room for a new one, or a place in the wait.
    fn try_take(&self, key: &K, waiting: &mut Waiting<'_, K, C>) -> Take<K, C> {
        let mut state = self.inner.lock();
        let now = Instant::now();
        self.inner.prune(&mut state, key, now);
        if let Some(entry) = state.idle.get_mut(key).and_then(Vec::pop) {
            let lease = self.lease(Inner::take_id(&mut state, key), key, entry.created);
            return Take::Idle(lease, entry.conn);
        }
        if self.inner.reserve(&mut state, key) {
            return Take::Room(self.lease(Inner::take_id(&mut state, key), key, now));
        }
        if !waiting.counted {
            let queued = state.waiting.entry(key.clone()).or_default();
            if *queued >= self.inner.bounds.max_waiting {
                self.inner.counters.timeout();
                return Take::Refused;
            }
            *queued += 1;
            waiting.counted = true;
        }
        Take::Full
    }

    fn lease(&self, id: u64, key: &K, created: Instant) -> Lease<K, C> {
        Lease {
            inner: self.inner.clone(),
            key: key.clone(),
            id,
            created,
            released: false,
        }
    }

    /// Closes the idle entries inside `scope` at once and marks the ones in use to close when
    /// they are released. Answers how many are still in use, and the mark that tells them from
    /// entries taken after the drain.
    pub fn drain(&self, scope: &DrainScope) -> Drained {
        let mut state = self.inner.lock();
        let mark = state.next_id;
        let keys: Vec<K> = state
            .idle
            .keys()
            .filter(|key| scope.matches(*key))
            .cloned()
            .collect();
        for key in keys {
            let closed = state.idle.remove(&key).map_or(0, |entries| entries.len());
            for _ in 0..closed {
                self.inner.forget(&mut state, &key, Closed::Drain);
            }
        }
        let marked: Vec<u64> = state
            .in_use
            .iter()
            .filter(|(_, key)| scope.matches(*key))
            .map(|(id, _)| *id)
            .collect();
        state.doomed.extend(marked.iter().copied());
        drop(state);
        self.inner.notify.notify_waiters();
        Drained {
            in_use: marked.len(),
            mark,
        }
    }

    /// Entries inside `scope` still in use that were taken before `mark` ([`Drained::mark`]):
    /// what a drain waits for, never an entry taken after it began.
    #[must_use]
    pub fn in_use(&self, scope: &DrainScope, mark: u64) -> usize {
        let state = self.inner.lock();
        state
            .in_use
            .iter()
            .filter(|(id, key)| **id < mark && scope.matches(*key))
            .count()
    }

    /// Waits until an entry is released or closed, or `until` passes. The wait counts from this
    /// call, not from the first poll: a release between a caller's check and its await is kept.
    pub fn changed(&self, until: Instant) -> impl Future<Output = ()> + '_ {
        let notified = self.inner.notify.notified();
        async move {
            let _ = tokio::time::timeout_at(until, notified).await;
        }
    }

    /// Counters and gauges.
    #[must_use]
    pub fn snapshot(&self) -> Snapshot {
        let state = self.inner.lock();
        let idle = state.idle.values().map(Vec::len).sum();
        let waiting = state.waiting.values().sum();
        self.inner
            .counters
            .snapshot(state.in_use.len(), idle, waiting)
    }
}

/// What [`Pool::drain`] left behind.
#[derive(Clone, Copy, Debug)]
pub struct Drained {
    /// Entries inside the scope still in use, to close on release.
    pub in_use: usize,
    /// Entries taken from here on came after the drain.
    pub mark: u64,
}

/// What one look under the lock found.
enum Take<K: Scoped, C: Pooled> {
    Idle(Lease<K, C>, C),
    Room(Lease<K, C>),
    Full,
    Refused,
}
