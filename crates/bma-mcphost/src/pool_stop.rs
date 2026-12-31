//! The pool's stops: idle, by pick, by evicted item, by kill scope, one key.
//!
//! | Stop | Servers |
//! |---|---|
//! | [`Pool::reap_idle`] | unused for the idle period, none in flight |
//! | `mcp.stop` ([`Pool::stop_where`]) | one connection's, or all; their slots are forgotten (breaker reset) and retired |
//! | [`Pool::evict`] | those whose environment holds an evicted item |
//! | [`Pool::kill`] | all; or those that served the project; or one of the runs |
//! | [`Pool::retire`] | one key's (an expired or revoked secret) |
//! | the sweeper ([`Pool::stop_where`]) | those that may do more than the person allows by now |
//!
//! A server something of survived (a process, a container) stays in the pool's list with its
//! place. The next stop tries it again, and so does the sweeper ([`Pool::stop_survivors`]).

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bma_capability::{KillScope, Stopped};
use bma_proc::StopMode;
use bma_types::ItemId;

use crate::pool::{Key, Pool};
use crate::process::Server;

/// Evictions remembered for starts in progress; a start older than all of them treats itself as
/// evicted.
const EVICTIONS_KEPT: usize = 256;
/// How long a survivor is left before it is stopped once more.
const AGAIN: Duration = Duration::from_secs(30);

impl Pool {
    /// Keeps `server` while `stopped` shows survivors; forgets it once none is left.
    pub(crate) fn keep_if_survived(&self, server: &Arc<Server>, stopped: Stopped) {
        if let Ok(mut kept) = self.survivors.lock() {
            kept.retain(|(_, held)| !Arc::ptr_eq(held, server));
            if stopped.survivors > 0 {
                kept.push((self.clock.now(), Arc::clone(server)));
            }
        }
    }

    /// Stops what survived a stop once more, [`AGAIN`] after it was last tried: until nothing is
    /// left it still has all it was started with.
    pub async fn stop_survivors(&self) {
        let now = self.clock.now();
        let kept = self.survivors.lock().map(|kept| kept.clone());
        let mut due = kept.unwrap_or_default();
        due.retain(|(tried, _)| now.saturating_sub(*tried) >= AGAIN);
        if !due.is_empty() {
            let pick = |server: &Server| due.iter().any(|(_, each)| std::ptr::eq(&**each, server));
            self.stop_where(pick, |_| false, StopMode::Kill).await;
        }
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
            let Ok(mut state) = slot.state.try_lock() else {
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
                let result = server.stop(StopMode::Graceful).await;
                self.keep_if_survived(&server, result);
                stopped += 1;
            }
        }
        stopped
    }

    /// Stops the servers `pick` selects, all at once, and forgets (and retires) the slots for
    /// which `reset` holds, failures included.
    pub async fn stop_where(
        &self,
        pick: impl Fn(&Server) -> bool,
        reset: impl Fn(&Key) -> bool,
        mode: StopMode,
    ) -> Stopped {
        // Held here first: forgetting a slot drops its server, which would kill it unreported.
        let targets: Vec<Arc<Server>> = self.servers().into_iter().filter(|s| pick(s)).collect();
        if let Ok(mut slots) = self.slots.lock() {
            slots.retain(|key, slot| {
                let forget = reset(key);
                if forget {
                    slot.retired.store(true, Ordering::SeqCst);
                }
                !forget
            });
        }
        let mut tasks = tokio::task::JoinSet::new();
        for server in targets {
            tasks.spawn(async move {
                let stopped = server.stop(mode).await;
                (server, stopped)
            });
        }
        let mut total = Stopped::default();
        while let Some(done) = tasks.join_next().await {
            let one = match done {
                Ok((server, stopped)) => {
                    self.keep_if_survived(&server, stopped);
                    stopped
                }
                Err(_) => Stopped {
                    stopped: 0,
                    survivors: 1,
                },
            };
            total.stopped = total.stopped.saturating_add(one.stopped);
            total.survivors = total.survivors.saturating_add(one.survivors);
        }
        total
    }

    /// The number of the latest eviction.
    #[must_use]
    pub fn eviction_generation(&self) -> u64 {
        self.evictions.lock().map_or(u64::MAX, |log| log.0)
    }

    /// An eviction after `since` named one of `items` (or the record cannot tell: true).
    #[must_use]
    pub fn evicted_since(&self, since: u64, items: &[ItemId]) -> bool {
        let Ok(log) = self.evictions.lock() else {
            return true;
        };
        let oldest = log.1.front().map_or(log.0, |(n, _)| n.saturating_sub(1));
        if since < oldest {
            return true;
        }
        log.1
            .iter()
            .any(|(n, evicted)| *n > since && evicted.iter().any(|item| items.contains(item)))
    }

    /// Stops every server whose environment holds one of `items`, and records the eviction for
    /// starts still in progress.
    pub async fn evict(&self, items: &[ItemId]) -> Stopped {
        if let Ok(mut log) = self.evictions.lock() {
            log.0 = log.0.saturating_add(1);
            let n = log.0;
            log.1.push_back((n, items.to_vec()));
            while log.1.len() > EVICTIONS_KEPT {
                log.1.pop_front();
            }
        }
        self.stop_where(
            |s| s.items.iter().any(|item| items.contains(item)),
            |_| false,
            StopMode::Kill,
        )
        .await
    }

    /// The kill switch: every server, or those that served the project or one of the runs.
    pub async fn kill(&self, scope: &KillScope) -> Stopped {
        match scope {
            KillScope::All => self.stop_where(|_| true, |_| true, StopMode::Kill).await,
            KillScope::Project(project) => {
                self.stop_where(|s| s.served_project(project), |_| false, StopMode::Kill)
                    .await
            }
            KillScope::Runs(runs) => {
                self.stop_where(|s| s.served_run(runs), |_| false, StopMode::Kill)
                    .await
            }
        }
    }

    /// Stops `key`'s server, if it has one.
    pub async fn retire(&self, key: &Key) -> Stopped {
        let Ok(slot) = self.slot(key) else {
            return Stopped::default();
        };
        let server = slot.state.lock().await.server.take();
        match server {
            Some(server) => {
                let stopped = server.stop(StopMode::Kill).await;
                self.keep_if_survived(&server, stopped);
                stopped
            }
            None => Stopped::default(),
        }
    }
}
