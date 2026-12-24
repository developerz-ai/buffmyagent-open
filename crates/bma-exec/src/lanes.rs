//! Parallelism (slice 19). [`Lanes`]: at most 5 requests running per (org, connection), shared
//! by single calls, steps and bulk items, the wait for a place bounded. The batch workers are
//! [`Fair`] (`fair.rs`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use bma_types::{ConnectionId, OrgId};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub use crate::fair::Fair;
use tokio::time::Instant;

type LaneMap = Mutex<HashMap<(OrgId, ConnectionId), Arc<Semaphore>>>;

/// The running-request semaphores, one per (org, connection) while it has callers. A clone is
/// the same lanes.
#[derive(Clone)]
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
