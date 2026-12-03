//! Giving an entry back: [`Lease::release`] keeps it idle unless a drain marked it, it is past
//! its life or its peer closed it; a lease dropped without it closes the entry.

use tokio::time::Instant;

use super::inner::{Entry, Inner, decrement};
use super::{Closed, Lease, Pooled, Scoped};

impl<K: Scoped, C: Pooled> Lease<K, C> {
    /// Gives `conn` back for reuse, unless a drain marked it, it is past its life or its peer
    /// closed it: then it is closed.
    pub fn release(mut self, conn: C) {
        self.released = true;
        let inner = &self.inner;
        let mut state = inner.lock();
        state.in_use.remove(&self.id);
        let now = Instant::now();
        let reason = if state.doomed.remove(&self.id) {
            Some(Closed::Drain)
        } else if inner.past_life(self.created, now) {
            Some(Closed::Life)
        } else if !conn.is_open() {
            Some(Closed::Broken)
        } else {
            None
        };
        match reason {
            Some(reason) => inner.forget(&mut state, &self.key, reason),
            None => state.idle.entry(self.key.clone()).or_default().push(Entry {
                conn,
                created: self.created,
                idle_since: now,
            }),
        }
        drop(state);
        inner.notify.notify_waiters();
    }

    /// The key it was leased under.
    #[must_use]
    pub fn key(&self) -> &K {
        &self.key
    }
}

impl<K: Scoped, C: Pooled> Drop for Lease<K, C> {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        let mut state = self.inner.lock();
        state.in_use.remove(&self.id);
        let reason = if state.doomed.remove(&self.id) {
            Closed::Drain
        } else {
            Closed::Broken
        };
        self.inner.forget(&mut state, &self.key, reason);
        drop(state);
        self.inner.notify.notify_waiters();
    }
}

/// A caller counted as waiting for `key`, uncounted when it stops.
pub(super) struct Waiting<'a, K: Scoped, C: Pooled> {
    pub inner: &'a Inner<K, C>,
    pub key: &'a K,
    pub counted: bool,
}

impl<K: Scoped, C: Pooled> Drop for Waiting<'_, K, C> {
    fn drop(&mut self) {
        if self.counted {
            decrement(&mut self.inner.lock().waiting, self.key);
        }
    }
}
