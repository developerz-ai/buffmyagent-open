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
//! Both end when the person changes, at this machine, what the server may reach ([`crate::reach`]).
//! No message can.
//!
//! A key whose configuration changed (another environment, a rotated secret) stops the old
//! server and starts a new one. Stops are in [`crate::pool_stop`].

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use bma_broker::Refusal;
use bma_proc::StopMode;
use bma_types::{Code, ConnectionId, ItemId};

use crate::config::{Clock, PoolLimits};
use crate::pin::Pin;
use crate::place::Place;
use crate::process::Server;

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
pub(crate) struct State {
    pub(crate) server: Option<Arc<Server>>,
    fingerprint: [u8; 32],
    failures: u32,
    retry_at: Option<Duration>,
    /// What the person allowed here at its last start.
    allowed: [u8; 32],
    pub(crate) last_used: Duration,
}

/// The number of the latest eviction, and the latest ones with their items.
pub(crate) type Evictions = (u64, std::collections::VecDeque<(u64, Vec<ItemId>)>);

/// One key's slot. A stop that forgets the slot retires it, so a start still running in it
/// stops its server instead of publishing it where nothing would reach it again.
#[derive(Default)]
pub(crate) struct Slot {
    pub(crate) state: tokio::sync::Mutex<State>,
    pub(crate) retired: AtomicBool,
}

/// Why a start gave no server.
pub(crate) enum NoServer {
    /// It never began: the request ended, or was refused, before anything of the server ran. That
    /// says nothing of the server.
    NeverBegan(Refusal),
    /// It failed, or was ended, once it had begun.
    Failed(Refusal),
}

/// A server, with the fingerprint and the opening it was spawned with.
pub(crate) type Started = (Arc<Server>, [u8; 32], [u8; 32]);

/// The servers of one enrolment.
pub struct Pool {
    pub(crate) limits: PoolLimits,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) slots: Mutex<HashMap<Key, Arc<Slot>>>,
    every: Arc<Mutex<Vec<Weak<Server>>>>,
    places: Arc<AtomicUsize>,
    /// Stopped servers something of survived (a process, a container), and when they were last
    /// tried: kept, with their pool place, until a later stop finds nothing left.
    pub(crate) survivors: Mutex<Vec<(Duration, Arc<Server>)>>,
    /// Evictions, numbered: a start compares the number it began at with what came after.
    pub(crate) evictions: Mutex<Evictions>,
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
            survivors: Mutex::new(Vec::new()),
            evictions: Mutex::new((0, std::collections::VecDeque::new())),
        }
    }

    pub(crate) fn slot(&self, key: &Key) -> Result<Arc<Slot>, Refusal> {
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
                        slot.state
                            .try_lock()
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

    /// The warm server of `slot`, or a new one from `start`. The caller holds the slot's `state`, and
    /// admitted the start since it does: `fingerprint` is what a warm server is reused only on, and
    /// `allowed` what the person opened to it at this machine by now (with that changed, a start
    /// waits for no earlier one that failed). Kept for the next call is what `start` says the server
    /// was spawned with. Only a start that began counts as a failed one ([`NoServer`]).
    ///
    /// # Errors
    ///
    /// `X_HELPER_BUSY` (full, backoff, breaker), or the start's own.
    pub(crate) async fn acquire<F, Fut>(
        &self,
        slot: &Slot,
        mut state: tokio::sync::MutexGuard<'_, State>,
        (fingerprint, allowed): ([u8; 32], [u8; 32]),
        start: F,
    ) -> Result<Arc<Server>, Refusal>
    where
        F: FnOnce(Place, Register) -> Fut,
        Fut: Future<Output = Result<Started, NoServer>>,
    {
        let now = self.clock.now();
        if state.allowed != allowed {
            state.allowed = allowed;
            state.failures = 0;
            state.retry_at = None;
        }
        if let Some(server) = state.server.clone() {
            if server.alive() && state.fingerprint == fingerprint {
                state.last_used = now;
                return Ok(server);
            }
            state.server = None;
            let stopped = server.stop(StopMode::Kill).await;
            self.keep_if_survived(&server, stopped);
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
        match start(place, register).await {
            Ok((server, ..)) if slot.retired.load(Ordering::SeqCst) => {
                let stopped = server.stop(StopMode::Kill).await;
                self.keep_if_survived(&server, stopped);
                Err(Refusal::from(Code::HelperTimeout).with_cause("stopped"))
            }
            Ok((server, fingerprint, allowed)) => {
                state.server = Some(Arc::clone(&server));
                state.fingerprint = fingerprint;
                state.allowed = allowed;
                state.failures = 0;
                state.retry_at = None;
                state.last_used = self.clock.now();
                Ok(server)
            }
            Err(NoServer::NeverBegan(refusal)) => Err(refusal),
            Err(NoServer::Failed(refusal)) => {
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
            slot.state.lock().await.last_used = self.clock.now();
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
}
