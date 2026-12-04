//! [`Fair`]: the batch workers (slice 19). One queue per org, served round robin, and one org
//! holds at most `org_cap` turns at once (review round 1, C1), so one org's batches can neither
//! starve another's nor hold every worker. The caller bounds its wait for a turn.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bma_broker::Refusal;
use bma_types::{Code, OrgId};
use tokio::sync::oneshot;

struct FairState {
    free: usize,
    held: HashMap<OrgId, usize>,
    queues: HashMap<OrgId, VecDeque<oneshot::Sender<Turn>>>,
    order: VecDeque<OrgId>,
}

struct FairInner {
    state: Mutex<FairState>,
    max_queued: usize,
    org_cap: usize,
}

/// Batch workers shared round robin by org.
#[derive(Clone)]
pub struct Fair {
    inner: Arc<FairInner>,
}

/// One worker's turn. Dropped, it passes to the next org in line that is under its cap.
pub struct Turn {
    inner: Option<Arc<FairInner>>,
    org: OrgId,
}

impl Drop for Turn {
    fn drop(&mut self) {
        let Some(inner) = self.inner.take() else {
            return;
        };
        let mut state = inner.lock();
        if let Some(held) = state.held.get_mut(&self.org) {
            *held = held.saturating_sub(1);
            if *held == 0 {
                state.held.remove(&self.org);
            }
        }
        state.free += 1;
        hand_over(&inner, &mut state);
    }
}

impl FairInner {
    fn lock(&self) -> MutexGuard<'_, FairState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn held(state: &FairState, org: OrgId) -> usize {
    state.held.get(&org).copied().unwrap_or(0)
}

/// Gives free turns to waiting orgs under their cap, in rotation. A waiter that left is passed
/// over; a turn sent to one that leaves later is dropped and passes on again.
fn hand_over(inner: &Arc<FairInner>, state: &mut FairState) {
    let mut rounds = state.order.len();
    while state.free > 0 && rounds > 0 {
        let Some(org) = state.order.pop_front() else {
            return;
        };
        if held(state, org) >= inner.org_cap {
            state.order.push_back(org);
            rounds -= 1;
            continue;
        }
        let next = state.queues.get_mut(&org).and_then(VecDeque::pop_front);
        if state
            .queues
            .get(&org)
            .is_some_and(|queue| !queue.is_empty())
        {
            state.order.push_back(org);
        } else {
            state.queues.remove(&org);
        }
        let Some(next) = next else {
            rounds -= 1;
            continue;
        };
        state.free -= 1;
        *state.held.entry(org).or_default() += 1;
        let turn = Turn {
            inner: Some(inner.clone()),
            org,
        };
        match next.send(turn) {
            Ok(()) => rounds = state.order.len(),
            Err(mut turn) => {
                // Never delivered: undo here, without the drop taking this lock again.
                turn.inner = None;
                state.free += 1;
                if let Some(held) = state.held.get_mut(&org) {
                    *held = held.saturating_sub(1);
                }
            }
        }
    }
}

impl Fair {
    /// `workers` turns, at most `max_queued` waiting and `org_cap` held per org.
    #[must_use]
    pub fn new(workers: usize, max_queued: usize, org_cap: usize) -> Self {
        Self {
            inner: Arc::new(FairInner {
                state: Mutex::new(FairState {
                    free: workers.max(1),
                    held: HashMap::new(),
                    queues: HashMap::new(),
                    order: VecDeque::new(),
                }),
                max_queued,
                org_cap: org_cap.max(1),
            }),
        }
    }

    /// A turn for `org`, after the orgs ahead in the rotation and once it is under its cap.
    ///
    /// # Errors
    ///
    /// `X_HELPER_BUSY` when the org already has `max_queued` waiting.
    pub async fn turn(&self, org: OrgId) -> Result<Turn, Refusal> {
        let waiting = {
            let mut state = self.inner.lock();
            // A free turn and nobody of this org ahead: take it, under the cap.
            if state.free > 0
                && !state.queues.contains_key(&org)
                && held(&state, org) < self.inner.org_cap
            {
                state.free -= 1;
                *state.held.entry(org).or_default() += 1;
                return Ok(Turn {
                    inner: Some(self.inner.clone()),
                    org,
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
            hand_over(&self.inner, &mut state);
            receiver
        };
        waiting
            .await
            .map_err(|_| Refusal::from(Code::HelperBusy).with_cause("batch queue"))
    }
}
