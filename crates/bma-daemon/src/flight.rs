//! Requests in flight on one enrolment: at most [`MAX_IN_FLIGHT`], each with the cancel a kill or
//! a shutdown fires, and a way to wait until none is left.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use bma_capability::{Cancel, CancelSource};
use tokio::sync::watch;

/// The most requests one enrolment works on at once; the next is `X_HELPER_BUSY`.
pub const MAX_IN_FLIGHT: usize = 64;

/// The registry of one enrolment.
pub struct InFlight {
    next: AtomicU64,
    running: Mutex<HashMap<u64, CancelSource>>,
    count: watch::Sender<usize>,
}

impl Default for InFlight {
    fn default() -> Self {
        Self {
            next: AtomicU64::new(0),
            running: Mutex::new(HashMap::new()),
            count: watch::Sender::new(0),
        }
    }
}

/// One admitted request. Dropping it frees its slot.
pub struct Slot<'a> {
    flight: &'a InFlight,
    id: u64,
    /// Fires when the request should stop.
    pub cancel: Cancel,
}

impl InFlight {
    /// Admits one request, or `None` when [`MAX_IN_FLIGHT`] are running.
    pub fn admit(&self) -> Option<Slot<'_>> {
        let mut running = self.running.lock().ok()?;
        if running.len() >= MAX_IN_FLIGHT {
            return None;
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (source, cancel) = Cancel::pair();
        running.insert(id, source);
        self.count.send_replace(running.len());
        Some(Slot {
            flight: self,
            id,
            cancel,
        })
    }

    /// Requests running now.
    #[must_use]
    pub fn count(&self) -> usize {
        *self.count.borrow()
    }

    /// Fires every running request's cancel. Returns how many there were.
    pub fn cancel_all(&self) -> usize {
        self.running.lock().map_or(0, |running| {
            for source in running.values() {
                source.cancel();
            }
            running.len()
        })
    }

    /// Resolves once nothing is running.
    pub async fn idle(&self) {
        let mut count = self.count.subscribe();
        let _ = count.wait_for(|count| *count == 0).await;
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        if let Ok(mut running) = self.flight.running.lock() {
            running.remove(&self.id);
            self.flight.count.send_replace(running.len());
        }
    }
}
