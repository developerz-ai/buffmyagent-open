//! Outbound pacing for `frame` sends.
//!
//! The node queues at most 32 frames per socket behind its `onFrame` and closes a socket past that
//! (`device-host.ts`, `DEVICE_FRAME_QUEUE_MAX`). A token bucket of 10 frames per second with a
//! burst of 20 keeps a busy helper under it. `response` and `beat` bypass the bucket: a late answer
//! costs a caller its deadline, and a late beat costs the socket.
//!
//! Frames wait in a local queue of 256. A full queue drops its oldest frame and counts it: a stale
//! status or event is worth less than the newest one.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Frames per second the bucket refills.
pub const FRAMES_PER_SECOND: u32 = 10;
/// Frames that may leave at once after a quiet spell.
pub const BURST: u32 = 20;
/// Frames waiting locally before the oldest is dropped.
pub const QUEUE_MAX: usize = 256;

/// A token bucket over a caller's clock: every method takes `now`, so a test moves time by hand.
#[derive(Debug)]
pub struct Bucket {
    tokens: f64,
    rate: f64,
    burst: f64,
    at: Instant,
}

impl Bucket {
    /// Full, as of `now`.
    #[must_use]
    pub fn new(rate: u32, burst: u32, now: Instant) -> Self {
        Self {
            tokens: f64::from(burst),
            rate: f64::from(rate),
            burst: f64::from(burst),
            at: now,
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.at).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
        self.at = self.at.max(now);
    }

    /// Takes one token if there is one.
    pub fn take(&mut self, now: Instant) -> bool {
        self.refill(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// How long until a token is there. Zero when one is there now.
    #[must_use]
    pub fn wait(&mut self, now: Instant) -> Duration {
        self.refill(now);
        if self.tokens >= 1.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64((1.0 - self.tokens) / self.rate)
        }
    }
}

/// The paced queue: what waits for a token, and what was dropped for lack of room.
#[derive(Debug)]
pub struct Pacer {
    bucket: Bucket,
    queue: VecDeque<String>,
    dropped: u64,
}

impl Pacer {
    #[must_use]
    pub fn new(now: Instant) -> Self {
        Self {
            bucket: Bucket::new(FRAMES_PER_SECOND, BURST, now),
            queue: VecDeque::new(),
            dropped: 0,
        }
    }

    /// Queues one encoded frame. A full queue drops its oldest first.
    pub fn push(&mut self, text: String) {
        if self.queue.len() >= QUEUE_MAX {
            self.queue.pop_front();
            self.dropped += 1;
        }
        self.queue.push_back(text);
    }

    /// The next frame that may leave now, if any.
    pub fn next(&mut self, now: Instant) -> Option<String> {
        if self.queue.is_empty() || !self.bucket.take(now) {
            return None;
        }
        self.queue.pop_front()
    }

    /// How long until the next frame may leave, or `None` when nothing waits.
    pub fn wait(&mut self, now: Instant) -> Option<Duration> {
        (!self.queue.is_empty()).then(|| self.bucket.wait(now))
    }

    /// Drops everything queued (the socket closed under it) and counts it.
    pub fn clear(&mut self) {
        self.dropped += self.queue.len() as u64;
        self.queue.clear();
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Frames dropped since the start, for lack of room or because the socket closed.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped
    }
}
