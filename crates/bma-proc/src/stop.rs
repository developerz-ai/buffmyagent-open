//! The stop ladder (slice step 2): interrupt, wait, terminate, wait, kill, each to every process
//! of the run but its trampoline, which exits by itself once they are gone (a last `SIGKILL`
//! reaches it if it has not), then count what is still alive from `/proc`. A stop never reports
//! done over a survivor: [`Stopped::survivors`] is what the kernel still shows, plus one for a
//! run that lost track of its processes ([`crate::group`]).
//!
//! | Step | Default wait after |
//! |---|---|
//! | `SIGINT` to every member | 30 s |
//! | `SIGTERM` to every member | 10 s |
//! | freeze, then `SIGKILL` to every member | 5 s |
//!
//! 45 s in all, the bound the spec states. Tests shorten the waits.

#[cfg(unix)]
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub use bma_capability::Stopped;

#[cfg(unix)]
use crate::group::{Sig, Tracker};

#[cfg(unix)]
/// How often a waiting step reads the process table again.
const TICK: Duration = Duration::from_millis(20);

/// The waits of the ladder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ladder {
    /// After the interrupt.
    pub interrupt: Duration,
    /// After the terminate.
    pub terminate: Duration,
    /// After the kill, for the kernel to finish.
    pub kill: Duration,
}

impl Default for Ladder {
    fn default() -> Self {
        Self {
            interrupt: Duration::from_secs(30),
            terminate: Duration::from_secs(10),
            kill: Duration::from_secs(5),
        }
    }
}

impl Ladder {
    /// The longest a stop takes.
    #[must_use]
    pub fn bound(&self) -> Duration {
        self.interrupt + self.terminate + self.kill
    }
}

/// How to stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopMode {
    /// The whole ladder: the run may save its work.
    Graceful,
    /// Straight to the kill (the kill switch, a crash recovery).
    Kill,
}

#[cfg(unix)]
/// Runs the ladder over `tracker`'s run.
pub(crate) async fn stop(tracker: &Arc<Mutex<Tracker>>, ladder: Ladder, mode: StopMode) -> Stopped {
    if mode == StopMode::Graceful {
        with(tracker, |t| t.signal(Sig::Interrupt));
        if gone_within(tracker, ladder.interrupt).await {
            return count(tracker);
        }
        with(tracker, |t| t.signal(Sig::Terminate));
        if gone_within(tracker, ladder.terminate).await {
            return count(tracker);
        }
    }
    with(tracker, Tracker::kill_now);
    if !gone_within(tracker, ladder.kill).await {
        // One more pass for anything a frozen process forked between the last scan and its
        // stop, then the trampoline itself, which starts nothing any more.
        with(tracker, |t| t.stop_leader());
        with(tracker, Tracker::kill_now);
        gone_within(tracker, TICK * 5).await;
        with(tracker, Tracker::kill_leader);
        gone_within(tracker, TICK * 5).await;
    }
    count(tracker)
}

#[cfg(unix)]
/// Waits until the run has no live process, or `limit` passed. `true` when none is left.
pub(crate) async fn gone_within(tracker: &Arc<Mutex<Tracker>>, limit: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        if with(tracker, |t| t.members().is_empty()) {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(TICK).await;
    }
}

#[cfg(unix)]
/// What the process table says now.
pub(crate) fn count(tracker: &Arc<Mutex<Tracker>>) -> Stopped {
    with(tracker, |t| {
        let survivors = t.members().len() + t.unknown();
        Stopped {
            stopped: u32::try_from(t.seen().saturating_sub(survivors)).unwrap_or(u32::MAX),
            survivors: u32::try_from(survivors).unwrap_or(u32::MAX),
        }
    })
}

#[cfg(unix)]
fn with<T>(tracker: &Arc<Mutex<Tracker>>, f: impl FnOnce(&mut Tracker) -> T) -> T {
    let mut guard = match tracker.lock() {
        Ok(guard) => guard,
        // A panic while holding the table leaves nothing half-written: the tracker only caches.
        Err(poisoned) => poisoned.into_inner(),
    };
    f(&mut guard)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_ladder_is_bounded_by_45_seconds() {
        assert_eq!(Ladder::default().bound(), Duration::from_secs(45));
    }
}
