//! Requests in flight on one enrolment: at most [`MAX_IN_FLIGHT`], each with the cancel a kill or
//! a shutdown fires, the project and run it names ([`Work`]), and a way to wait until none (or
//! none of a kill's scope) is left. While a kill holds the door ([`InFlight::hold`]) nothing new
//! is admitted, so no request starts behind the kill's back.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use bma_capability::{Cancel, CancelSource, KillScope};
use tokio::sync::watch;

/// The most requests one enrolment works on at once; the next is `X_HELPER_BUSY`.
pub const MAX_IN_FLIGHT: usize = 64;

/// Why a request was not admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Full {
    /// [`MAX_IN_FLIGHT`] are running, or a kill holds the door: `X_HELPER_BUSY`.
    Busy,
    /// The daemon is shutting down: `X_HELPER_OFFLINE`.
    Stopping,
}

/// The project and run a request names (its body's `project.id` and `actor.run`), so a project
/// or run kill cancels it. A request sent as a transfer (`{ "xfer": … }`) names them only inside
/// the bytes it takes later: it is `unknown`, and every scoped kill cancels and counts it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Work {
    /// The project's UUID.
    pub project: Option<String>,
    /// The run's UUID.
    pub run: Option<String>,
    /// Its project and run cannot be read at admission.
    pub unknown: bool,
}

impl Work {
    /// What `body` names.
    #[must_use]
    pub fn of(body: &serde_json::Map<String, serde_json::Value>) -> Self {
        let text =
            |value: Option<&serde_json::Value>| value.and_then(|v| v.as_str()).map(str::to_owned);
        Self {
            project: text(body.get("project").and_then(|p| p.get("id"))),
            run: text(body.get("actor").and_then(|a| a.get("run"))),
            unknown: body.contains_key("xfer"),
        }
    }

    fn within(&self, scope: &KillScope) -> bool {
        match scope {
            _ if self.unknown => true,
            KillScope::All => true,
            KillScope::Project(project) => self.project.as_ref() == Some(project),
            KillScope::Runs(runs) => self.run.as_ref().is_some_and(|run| runs.contains(run)),
        }
    }
}

/// The registry of one enrolment.
pub struct InFlight {
    next: AtomicU64,
    stopping: std::sync::atomic::AtomicBool,
    running: Mutex<HashMap<u64, (CancelSource, Work)>>,
    count: watch::Sender<usize>,
    holds: AtomicUsize,
}

impl Default for InFlight {
    fn default() -> Self {
        Self {
            next: AtomicU64::new(0),
            stopping: std::sync::atomic::AtomicBool::new(false),
            running: Mutex::new(HashMap::new()),
            count: watch::Sender::new(0),
            holds: AtomicUsize::new(0),
        }
    }
}

/// Keeps new requests out while it lives (a kill in progress).
pub struct Hold<'a>(&'a InFlight);

impl Drop for Hold<'_> {
    fn drop(&mut self) {
        self.0.holds.fetch_sub(1, Ordering::SeqCst);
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
    /// Admits one request: refused once [`InFlight::stop_admitting`] ran, while a kill's
    /// [`InFlight::hold`] is on, or while [`MAX_IN_FLIGHT`] are running. All are checked under
    /// one lock.
    ///
    /// # Errors
    ///
    /// [`Full`].
    pub fn admit(&self) -> Result<Slot<'_>, Full> {
        self.admit_work(Work::default())
    }

    /// As [`InFlight::admit`], for a request that names `work`.
    ///
    /// # Errors
    ///
    /// [`Full`].
    pub fn admit_work(&self, work: Work) -> Result<Slot<'_>, Full> {
        let mut running = self.running.lock().map_err(|_| Full::Busy)?;
        if self.stopping.load(Ordering::SeqCst) {
            return Err(Full::Stopping);
        }
        if running.len() >= MAX_IN_FLIGHT || self.holds.load(Ordering::SeqCst) > 0 {
            return Err(Full::Busy);
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (source, cancel) = Cancel::pair();
        running.insert(id, (source, work));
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

    /// Admits nothing new until the hold is dropped. Taken under the same lock as an admission,
    /// so a request is either admitted before it (and is running, so a cancel reaches it) or
    /// refused.
    pub fn hold(&self) -> Hold<'_> {
        let _running = self.running.lock();
        self.holds.fetch_add(1, Ordering::SeqCst);
        Hold(self)
    }

    /// Requests running now.
    #[must_use]
    pub fn count(&self) -> usize {
        *self.count.borrow()
    }

    /// Fires every running request's cancel. Returns how many there were.
    pub fn cancel_all(&self) -> usize {
        self.cancel_scope(&KillScope::All)
    }

    /// Fires the cancel of every running request within `scope`. Returns how many there were.
    pub fn cancel_scope(&self, scope: &KillScope) -> usize {
        self.running.lock().map_or(0, |running| {
            let mut fired = 0;
            for (source, work) in running.values() {
                if work.within(scope) {
                    source.cancel();
                    fired += 1;
                }
            }
            fired
        })
    }

    /// Requests within `scope` running now.
    #[must_use]
    pub fn count_scope(&self, scope: &KillScope) -> usize {
        self.running.lock().map_or(0, |running| {
            running
                .values()
                .filter(|(_, work)| work.within(scope))
                .count()
        })
    }

    /// Resolves once nothing within `scope` is running.
    pub async fn idle_scope(&self, scope: &KillScope) {
        let mut count = self.count.subscribe();
        while self.count_scope(scope) > 0 {
            if count.changed().await.is_err() {
                return;
            }
        }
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

    #[test]
    fn a_transfer_whose_project_is_not_known_yet_is_inside_every_scoped_kill() {
        let flight = InFlight::default();
        let body = serde_json::json!({ "xfer": "x1" });
        let work = Work::of(body.as_object().unwrap());
        let held = flight.admit_work(work).ok().unwrap();
        assert_eq!(flight.count_scope(&KillScope::Project("p1".into())), 1);
        assert_eq!(flight.cancel_scope(&KillScope::Runs(vec!["r1".into()])), 1);
        assert!(held.cancel.is_cancelled());
    }

    #[test]
    fn a_scoped_cancel_fires_only_the_work_it_names() {
        let flight = InFlight::default();
        let work = |project: &str, run: Option<&str>| Work {
            project: Some(project.into()),
            run: run.map(str::to_owned),
            unknown: false,
        };
        let a = flight.admit_work(work("p1", Some("r1"))).ok().unwrap();
        let b = flight.admit_work(work("p2", Some("r2"))).ok().unwrap();
        let c = flight.admit_work(work("p2", None)).ok().unwrap();
        assert_eq!(flight.cancel_scope(&KillScope::Runs(vec!["r2".into()])), 1);
        assert_eq!(flight.cancel_scope(&KillScope::Project("p1".into())), 1);
        assert_eq!(flight.count_scope(&KillScope::Project("p2".into())), 2);
        let fired = |slot: &Slot<'_>| slot.cancel.is_cancelled();
        assert_eq!((fired(&a), fired(&b), fired(&c)), (true, true, false));
    }
}
