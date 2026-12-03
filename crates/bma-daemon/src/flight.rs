//! Requests in flight on one enrolment: at most [`MAX_IN_FLIGHT`], each with the cancel a kill or
//! a shutdown fires, and a way to wait until none is left.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use bma_capability::{Cancel, CancelSource};
use tokio::sync::watch;

/// The most requests one enrolment works on at once; the next is `X_HELPER_BUSY`.
pub const MAX_IN_FLIGHT: usize = 64;

/// Why a request was not admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Full {
    /// [`MAX_IN_FLIGHT`] are running: `X_HELPER_BUSY`.
    Busy,
    /// The daemon is shutting down: `X_HELPER_OFFLINE`.
    Stopping,
}

/// The registry of one enrolment.
pub struct InFlight {
    next: AtomicU64,
    stopping: std::sync::atomic::AtomicBool,
    running: Mutex<HashMap<u64, CancelSource>>,
    count: watch::Sender<usize>,
}

impl Default for InFlight {
    fn default() -> Self {
        Self {
            next: AtomicU64::new(0),
            stopping: std::sync::atomic::AtomicBool::new(false),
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
    /// Admits one request: refused once [`InFlight::stop_admitting`] ran or while
    /// [`MAX_IN_FLIGHT`] are running. Both are checked under one lock.
    ///
    /// # Errors
    ///
    /// [`Full`].
    pub fn admit(&self) -> Result<Slot<'_>, Full> {
        let mut running = self.running.lock().map_err(|_| Full::Busy)?;
        if self.stopping.load(Ordering::SeqCst) {
            return Err(Full::Stopping);
        }
        if running.len() >= MAX_IN_FLIGHT {
            return Err(Full::Busy);
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (source, cancel) = Cancel::pair();
        running.insert(id, source);
        self.count.send_replace(running.len());
        Ok(Slot {
            flight: self,
            id,
            cancel,
        })
    }

    /// Admits nothing from now on. Taken under the lock, so no admission races it.
    pub fn stop_admitting(&self) {
        let _running = self.running.lock();
        self.stopping.store(true, Ordering::SeqCst);
    }

    /// [`InFlight::stop_admitting`] ran.
    #[must_use]
    pub fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_is_admitted_once_stopping_even_with_room() {
        let flight = InFlight::default();
        let held = flight.admit().ok();
        assert!(held.is_some());
        flight.stop_admitting();
        assert_eq!(flight.admit().err(), Some(Full::Stopping));
        drop(held);
        assert_eq!(flight.admit().err(), Some(Full::Stopping));
    }
}
