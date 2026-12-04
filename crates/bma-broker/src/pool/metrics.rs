//! Per pool: in use, idle, waiting, acquire timeouts, opened, and closed by reason.

use std::sync::atomic::{AtomicU64, Ordering};

/// Why an entry was closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Closed {
    /// Idle past the idle time.
    Idle,
    /// Past its maximum life.
    Life,
    /// A drain (evict, version change, revoke, kill switch).
    Drain,
    /// Its peer closed it, its holder dropped it, or a reset failed.
    Broken,
    /// Closed to make room under the process ceiling.
    Ceiling,
}

/// A pool's numbers at one moment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// Entries in use.
    pub in_use: usize,
    /// Entries idle.
    pub idle: usize,
    /// Callers waiting for room.
    pub waiting: usize,
    /// Acquires refused as full.
    pub acquire_timeouts: u64,
    /// Entries opened.
    pub opened: u64,
    /// Closed idle.
    pub closed_idle: u64,
    /// Closed past their life.
    pub closed_life: u64,
    /// Closed by a drain.
    pub closed_drain: u64,
    /// Closed broken.
    pub closed_broken: u64,
    /// Closed for the ceiling.
    pub closed_ceiling: u64,
}

#[derive(Default)]
pub(super) struct Counters {
    timeouts: AtomicU64,
    opened: AtomicU64,
    idle: AtomicU64,
    life: AtomicU64,
    drain: AtomicU64,
    broken: AtomicU64,
    ceiling: AtomicU64,
}

impl Counters {
    pub fn timeout(&self) {
        self.timeouts.fetch_add(1, Ordering::Relaxed);
    }

    pub fn opened(&self) {
        self.opened.fetch_add(1, Ordering::Relaxed);
    }

    pub fn closed(&self, reason: Closed) {
        let counter = match reason {
            Closed::Idle => &self.idle,
            Closed::Life => &self.life,
            Closed::Drain => &self.drain,
            Closed::Broken => &self.broken,
            Closed::Ceiling => &self.ceiling,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self, in_use: usize, idle: usize, waiting: usize) -> Snapshot {
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        Snapshot {
            in_use,
            idle,
            waiting,
            acquire_timeouts: read(&self.timeouts),
            opened: read(&self.opened),
            closed_idle: read(&self.idle),
            closed_life: read(&self.life),
            closed_drain: read(&self.drain),
            closed_broken: read(&self.broken),
            closed_ceiling: read(&self.ceiling),
        }
    }
}
