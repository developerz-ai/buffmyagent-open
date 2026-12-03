//! The pool (contracts, "Pooling and polling"): one server per key (connection, pin), reused
//! while warm.
//!
//! | Rule | Number | When broken |
//! |---|---|---|
//! | servers per enrolment | 16 | `X_HELPER_BUSY`, `meta.retry_after_ms` until the oldest idles out |
//! | idle stop | 10 minutes since last use | [`Pool::reap_idle`], on the injected clock |
//! | restart backoff | 1 s doubling to 60 s | `X_HELPER_BUSY`, cause `backoff`, `meta.retry_after_ms` |
//! | breaker | 5 failed starts in a row | `X_HELPER_BUSY`, cause `breaker`, until `mcp.stop` or the idle period |
//!
//! A key whose configuration changed (another environment, a rotated secret) stops the old
//! server and starts a new one.

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use bma_broker::Refusal;
use bma_capability::Stopped;
use bma_proc::StopMode;
use bma_types::{Code, ConnectionId, ItemId};

use crate::config::{Clock, PoolLimits};
use crate::pin::Pin;
use crate::process::{Place, Server};

/// What a server is pooled by.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Key {
    /// The connection.
    pub connection: ConnectionId,
    /// Its pinned version.
    pub pin: Pin,
}

/// Called with a server right after its spawn, so a stop or an eviction reaches it while it
/// is still starting.
pub type Register = Arc<dyn Fn(&Arc<Server>) + Send + Sync>;

#[derive(Default)]
struct State {
    server: Option<Arc<Server>>,
    fingerprint: [u8; 32],
    failures: u32,
    retry_at: Option<Duration>,
    last_used: Duration,
}

/// The servers of one enrolment.
pub struct Pool {
    limits: PoolLimits,
    clock: Arc<dyn Clock>,
    slots: Mutex<HashMap<Key, Arc<tokio::sync::Mutex<State>>>>,
    every: Arc<Mutex<Vec<Weak<Server>>>>,
    places: Arc<AtomicUsize>,
}

fn busy(cause: &'static str, wait: Duration) -> Refusal {
    let ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX).max(1);
    Refusal::from(Code::HelperBusy)
        .with_cause(cause)
        .with_meta("retry_after_ms", ms.to_string())
}

impl Pool {
    /// An empty pool.
    #[must_use]
    pub fn new(limits: PoolLimits, clock: Arc<dyn Clock>) -> Self {
        Self {
            limits,
            clock,
            slots: Mutex::new(HashMap::new()),
            every: Arc::new(Mutex::new(Vec::new())),
            places: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn slot(&self, key: &Key) -> Result<Arc<tokio::sync::Mutex<State>>, Refusal> {
        let mut slots = self.slots.lock().map_err(|_| Code::HelperBusy)?;
        Ok(slots.entry(key.clone()).or_default().clone())
    }

    fn backoff(&self, failures: u32) -> Duration {
        let doubled = self
            .limits
            .backoff_first
            .saturating_mul(1u32 << failures.saturating_sub(1).min(16));
        doubled.min(self.limits.backoff_max)
    }

    /// Takes a place, or says how long until one frees.
    fn take_place(&self) -> Result<Place, Refusal> {
        let max = self.limits.max_servers;
        let taken = self
            .places
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < max).then_some(n + 1)
            });
        if taken.is_ok() {
            return Ok(Place::held(Arc::clone(&self.places)));
        }
        let now = self.clock.now();
        let soonest = self
            .slots
            .lock()
            .ok()
            .and_then(|slots| {
                slots
                    .values()
                    .filter_map(|slot| {
                        slot.try_lock()
                            .ok()
                            .filter(|s| s.server.is_some())
                            .map(|s| s.last_used)
                    })
                    .min()
            })
            .map_or(self.limits.idle, |oldest| {
                (oldest + self.limits.idle).saturating_sub(now)
            });
        Err(busy("full", soonest))
    }

    /// The warm server of `key`, or a new one from `start`.
    ///
    /// # Errors
    ///
    /// `X_HELPER_BUSY` (full, backoff, breaker) or the start's own refusal.
    pub async fn acquire<F, Fut>(
        &self,
        key: &Key,
        fingerprint: [u8; 32],
        start: F,
    ) -> Result<Arc<Server>, Refusal>
    where
        F: FnOnce(Place, Register) -> Fut,
        Fut: Future<Output = Result<Arc<Server>, Refusal>>,
    {
        let slot = self.slot(key)?;
        let mut state = slot.lock().await;
        let now = self.clock.now();
        if let Some(server) = state.server.clone() {
            if server.alive() && state.fingerprint == fingerprint {
                state.last_used = now;
                return Ok(server);
            }
            state.server = None;
            server.stop(StopMode::Kill).await;
        }
        if let Some(at) = state.retry_at.filter(|at| now < *at) {
            let cause = if state.failures >= self.limits.breaker_after {
                "breaker"
            } else {
                "backoff"
            };
            return Err(busy(cause, at - now));
        }
        let place = self.take_place()?;
        let every = Arc::clone(&self.every);
        let register: Register = Arc::new(move |server| {
            if let Ok(mut list) = every.lock() {
                list.retain(|weak| weak.strong_count() > 0);
                list.push(Arc::downgrade(server));
            }
        });
        let started = start(place, register).await;
        match started {
            Ok(server) => {
                state.server = Some(Arc::clone(&server));
                state.fingerprint = fingerprint;
                state.failures = 0;
                state.retry_at = None;
                state.last_used = self.clock.now();
                Ok(server)
            }
            Err(refusal) => {
                state.failures = state.failures.saturating_add(1);
                let wait = if state.failures >= self.limits.breaker_after {
                    tracing::warn!("a stdio server failed to start 5 times: its breaker is open");
                    self.limits.idle
                } else {
                    self.backoff(state.failures)
                };
                state.retry_at = Some(self.clock.now() + wait);
                Err(refusal)
            }
        }
    }

    /// Records a use of `key`'s server now.
    pub async fn touch(&self, key: &Key) {
        if let Ok(slot) = self.slot(key) {
            slot.lock().await.last_used = self.clock.now();
        }
    }

    /// Every server started and not yet dropped, stopping or not.
    #[must_use]
    pub fn servers(&self) -> Vec<Arc<Server>> {
        self.every
            .lock()
            .map(|every| every.iter().filter_map(Weak::upgrade).collect())
            .unwrap_or_default()
    }

    /// Servers alive now.
    #[must_use]
    pub fn active(&self) -> u32 {
        let alive = self
            .servers()
            .iter()
            .filter(|server| server.alive())
            .count();
        u32::try_from(alive).unwrap_or(u32::MAX)
    }

    /// Stops the servers idle for the idle period. Returns how many stopped.
    pub async fn reap_idle(&self) -> u32 {
        let now = self.clock.now();
        let slots: Vec<_> = self
            .slots
            .lock()
            .map(|slots| slots.values().cloned().collect())
            .unwrap_or_default();
        let mut stopped = 0;
        for slot in slots {
            let Ok(mut state) = slot.try_lock() else {
                continue;
            };
            let idle = now.saturating_sub(state.last_used) >= self.limits.idle;
            let busy = state
                .server
                .as_ref()
                .is_some_and(|s| s.in_flight.load(Ordering::SeqCst) > 0);
            if idle
                && !busy
                && let Some(server) = state.server.take()
            {
                server.stop(StopMode::Graceful).await;
                stopped += 1;
            }
        }
        stopped
    }

    /// Stops the servers `pick` selects, all at once, and forgets their slots' failures when
    /// `reset` holds for the key.
    pub async fn stop_where(
        &self,
        pick: impl Fn(&Server) -> bool,
        reset: impl Fn(&Key) -> bool,
        mode: StopMode,
    ) -> Stopped {
        // Held here first: forgetting a slot drops its server, which would kill it unreported.
        let targets: Vec<Arc<Server>> = self.servers().into_iter().filter(|s| pick(s)).collect();
        if let Ok(mut slots) = self.slots.lock() {
            slots.retain(|key, _| !reset(key));
        }
        let mut tasks = tokio::task::JoinSet::new();
        for server in targets {
            tasks.spawn(async move { server.stop(mode).await });
        }
        let mut total = Stopped::default();
        while let Some(done) = tasks.join_next().await {
            let one = done.unwrap_or(Stopped {
                stopped: 0,
                survivors: 1,
            });
            total.stopped = total.stopped.saturating_add(one.stopped);
            total.survivors = total.survivors.saturating_add(one.survivors);
        }
        total
    }

    /// Stops every server whose environment holds one of `items`.
    pub async fn evict(&self, items: &[ItemId]) -> Stopped {
        self.stop_where(
            |s| s.items.iter().any(|item| items.contains(item)),
            |_| false,
            StopMode::Kill,
        )
        .await
    }
}
