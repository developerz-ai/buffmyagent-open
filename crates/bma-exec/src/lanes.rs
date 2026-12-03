//! Parallelism (slice 19). [`Lanes`]: at most 5 requests running per (org, connection), shared
//! by single calls, steps and bulk items. [`Fair`]: the batch workers, one queue per org served
//! round robin, so one org's batches cannot starve another's. Both waits are bounded.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};

use bma_broker::Refusal;
use bma_types::{Code, ConnectionId, OrgId};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use tokio::time::Instant;

type LaneMap = Mutex<HashMap<(OrgId, ConnectionId), Arc<Semaphore>>>;

/// The running-request semaphores, one per (org, connection) while it has callers.
pub struct Lanes {
    width: usize,
    map: Arc<LaneMap>,
}

/// A place in a lane; the semaphore goes when its last holder leaves.
pub struct LanePermit {
    map: Arc<LaneMap>,
    key: (OrgId, ConnectionId),
    permit: Option<OwnedSemaphorePermit>,
}

impl Drop for LanePermit {
    fn drop(&mut self) {
        drop(self.permit.take());
        let mut map = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        let width_back = map
            .get(&self.key)
            .is_some_and(|lane| Arc::strong_count(lane) == 1);
        if width_back {
            map.remove(&self.key);
        }
    }
}

impl Lanes {
    /// Lanes of `width` running requests each.
    #[must_use]
    pub fn new(width: usize) -> Self {
        Self {
            width: width.max(1),
            map: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// A place in the lane of `(org, connection)`, waiting until `until` at most.
    ///
    /// # Errors
    ///
    /// `None` when no place came in time: the caller answers its kind's full-pool refusal.
    pub async fn enter(
        &self,
        org: OrgId,
        connection: ConnectionId,
        until: Instant,
    ) -> Option<LanePermit> {
        let key = (org, connection);
        let lane = {
            let mut map = self.map.lock().unwrap_or_else(PoisonError::into_inner);
            map.entry(key)
                .or_insert_with(|| Arc::new(Semaphore::new(self.width)))
                .clone()
        };
        let mut permit = LanePermit {
            map: self.map.clone(),
            key,
            permit: None,
        };
        let acquired = tokio::time::timeout_at(until, lane.acquire_owned()).await;
        permit.permit = Some(acquired.ok()?.ok()?);
        Some(permit)
    }
}

struct FairState {
    free: usize,
    queues: HashMap<OrgId, VecDeque<oneshot::Sender<Turn>>>,
    order: VecDeque<OrgId>,
}

struct FairInner {
    state: Mutex<FairState>,
    max_queued: usize,
}

/// Batch workers shared round robin by org.
#[derive(Clone)]
pub struct Fair {
    inner: Arc<FairInner>,
}

/// One worker's turn. Dropped, it passes to the next org in line.
pub struct Turn {
    inner: Option<Arc<FairInner>>,
}

impl Drop for Turn {
    fn drop(&mut self) {
        let Some(inner) = self.inner.take() else {
            return;
        };
        let mut state = inner.state.lock().unwrap_or_else(PoisonError::into_inner);
        while let Some(org) = state.order.pop_front() {
            let Some(queue) = state.queues.get_mut(&org) else {
                continue;
            };
            let next = queue.pop_front();
            if queue.is_empty() {
                state.queues.remove(&org);
            } else {
                state.order.push_back(org);
            }
            if let Some(next) = next {
                let turn = Turn {
                    inner: Some(inner.clone()),
                };
                // A waiter that left before the send: the turn goes to the next one. One that
                // leaves after it drops the turn it was sent, which passes it on again.
                match next.send(turn) {
                    Ok(()) => return,
                    Err(mut turn) => turn.inner = None,
                }
            }
        }
        state.free += 1;
    }
}

impl Fair {
    /// `workers` turns, at most `max_queued` waiting per org.
    #[must_use]
    pub fn new(workers: usize, max_queued: usize) -> Self {
        Self {
            inner: Arc::new(FairInner {
                state: Mutex::new(FairState {
                    free: workers.max(1),
                    queues: HashMap::new(),
                    order: VecDeque::new(),
                }),
                max_queued,
            }),
        }
    }

    /// A turn for `org`, after the orgs ahead in the rotation.
    ///
    /// # Errors
    ///
    /// `X_HELPER_BUSY` when the org already has `max_queued` waiting.
    pub async fn turn(&self, org: OrgId) -> Result<Turn, Refusal> {
        let waiting = {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            // A free turn means nobody still waiting: a turn is handed to a waiter before it is
            // freed, and only waiters that left can be left in the queues.
            if state.free > 0 {
                state.free -= 1;
                return Ok(Turn {
                    inner: Some(self.inner.clone()),
                });
            }
            let queue = state.queues.entry(org).or_default();
            if queue.len() >= self.inner.max_queued {
                return Err(Refusal::from(Code::HelperBusy).with_cause("batch queue"));
            }
            let (sender, receiver) = oneshot::channel();
            queue.push_back(sender);
            if !state.order.contains(&org) {
                state.order.push_back(org);
            }
            receiver
        };
        waiting
            .await
            .map_err(|_| Refusal::from(Code::HelperBusy).with_cause("batch queue"))
    }
}
