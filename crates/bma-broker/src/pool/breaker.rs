//! [`Breakers`]: a circuit breaker per (org, connection). It opens after 5 consecutive connect
//! or 5xx failures, and after 30 s plus a jitter of up to 3 s lets one trial call through
//! (half-open). The trial's success closes it, its failure opens it again. Time comes from a
//! [`Monotonic`] clock, so a test drives it with [`ManualClock`].

use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bma_types::{ConnectionId, OrgId};

/// A monotonic clock: time since some fixed start.
pub trait Monotonic: Send + Sync {
    /// Time since the clock's start.
    fn now(&self) -> Duration;
}

/// The process's monotonic clock.
#[derive(Debug)]
pub struct SystemMonotonic(Instant);

impl Default for SystemMonotonic {
    fn default() -> Self {
        Self(Instant::now())
    }
}

impl Monotonic for SystemMonotonic {
    fn now(&self) -> Duration {
        self.0.elapsed()
    }
}

/// A clock a test moves by hand.
#[derive(Debug, Default)]
pub struct ManualClock(AtomicU64);

impl ManualClock {
    /// Moves the clock forward.
    pub fn advance(&self, by: Duration) {
        let ms = u64::try_from(by.as_millis()).unwrap_or(u64::MAX);
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}

impl Monotonic for ManualClock {
    fn now(&self) -> Duration {
        Duration::from_millis(self.0.load(Ordering::SeqCst))
    }
}

/// The breaker's numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BreakerConfig {
    /// Consecutive failures that open it.
    pub failures: u32,
    /// How long it stays open before a trial.
    pub open_for: Duration,
    /// The most jitter added to `open_for`, so many breakers do not retry together.
    pub jitter: Duration,
}

impl Default for BreakerConfig {
    fn default() -> Self {
        Self {
            failures: 5,
            open_for: Duration::from_secs(30),
            jitter: Duration::from_secs(3),
        }
    }
}

/// How a call may go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    /// Closed: as usual.
    Closed,
    /// Half-open: this call is the one trial.
    Trial,
}

#[derive(Clone, Copy, Debug)]
enum State {
    Closed { failures: u32 },
    Open { until: Duration, opened: u64 },
    HalfOpen { since: Duration, opened: u64 },
}

/// The breakers of one executor, by (org, connection). Only failing pairs are held.
pub struct Breakers {
    clock: Arc<dyn Monotonic>,
    config: BreakerConfig,
    states: Mutex<HashMap<(OrgId, ConnectionId), State>>,
    opened: AtomicU64,
}

impl Breakers {
    /// Breakers on `clock`.
    #[must_use]
    pub fn new(clock: Arc<dyn Monotonic>, config: BreakerConfig) -> Self {
        Self {
            clock,
            config,
            states: Mutex::new(HashMap::new()),
            opened: AtomicU64::new(0),
        }
    }

    /// Whether a call to `(org, connection)` may go.
    ///
    /// # Errors
    ///
    /// While open (or while another trial runs), the time after which to retry.
    pub fn admit(&self, org: OrgId, connection: ConnectionId) -> Result<Admit, Duration> {
        let now = self.clock.now();
        let mut states = self.states.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(state) = states.get_mut(&(org, connection)) else {
            return Ok(Admit::Closed);
        };
        match *state {
            State::Closed { .. } => Ok(Admit::Closed),
            State::Open { until, opened } if now >= until => {
                *state = State::HalfOpen { since: now, opened };
                Ok(Admit::Trial)
            }
            State::Open { until, .. } => Err(until.saturating_sub(now)),
            // A trial that never reported back (its call was dropped) is replaced after a while.
            State::HalfOpen { since, opened } if now >= since + self.config.open_for => {
                *state = State::HalfOpen { since: now, opened };
                Ok(Admit::Trial)
            }
            State::HalfOpen { since, .. } => {
                Err((since + self.config.open_for).saturating_sub(now))
            }
        }
    }

    /// The time after which to retry while `(org, connection)` would refuse a call: open and not
    /// yet due a trial, or a trial already running. Reads only: [`Breakers::admit`] still moves an
    /// open breaker to its trial.
    #[must_use]
    pub fn blocked(&self, org: OrgId, connection: ConnectionId) -> Option<Duration> {
        let now = self.clock.now();
        let states = self.states.lock().unwrap_or_else(PoisonError::into_inner);
        match states.get(&(org, connection))? {
            State::Open { until, .. } if now < *until => Some(until.saturating_sub(now)),
            State::HalfOpen { since, .. } if now < *since + self.config.open_for => {
                Some((*since + self.config.open_for).saturating_sub(now))
            }
            _ => None,
        }
    }

    /// Records how a call went: `failed` for a connect failure or a 5xx answer.
    pub fn record(&self, org: OrgId, connection: ConnectionId, failed: bool) {
        let now = self.clock.now();
        let mut states = self.states.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (org, connection);
        let state = states
            .get(&key)
            .copied()
            .unwrap_or(State::Closed { failures: 0 });
        let next = match (state, failed) {
            (_, false) => None,
            (State::Closed { failures }, true) if failures + 1 < self.config.failures => {
                Some(State::Closed {
                    failures: failures + 1,
                })
            }
            (State::Closed { .. }, true) => Some(self.open(key, now, 0)),
            (State::HalfOpen { opened, .. }, true) => Some(self.open(key, now, opened + 1)),
            // A call admitted before it opened: the breaker is already open.
            (open @ State::Open { .. }, true) => Some(open),
        };
        match next {
            Some(next) => {
                states.insert(key, next);
            }
            None => {
                states.remove(&key);
            }
        }
    }

    /// Times a breaker opened, for the metrics.
    #[must_use]
    pub fn opened_total(&self) -> u64 {
        self.opened.load(Ordering::Relaxed)
    }

    fn open(&self, key: (OrgId, ConnectionId), now: Duration, opened: u64) -> State {
        self.opened.fetch_add(1, Ordering::Relaxed);
        State::Open {
            until: now + self.config.open_for + self.jitter(key, opened),
            opened,
        }
    }

    /// A jitter in `[0, config.jitter)`, fixed per pair and opening: no random source.
    fn jitter(&self, key: (OrgId, ConnectionId), opened: u64) -> Duration {
        let span = u64::try_from(self.config.jitter.as_millis()).unwrap_or(u64::MAX);
        if span == 0 {
            return Duration::ZERO;
        }
        let mut hasher = DefaultHasher::new();
        (key, opened).hash(&mut hasher);
        Duration::from_millis(hasher.finish() % span)
    }
}
