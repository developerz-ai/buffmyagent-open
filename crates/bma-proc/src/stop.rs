//! The stop ladder (slice step 2): interrupt, wait, terminate, wait, kill, each to every process
//! of the run but its trampoline, which exits by itself once they are gone. When it has not, the
//! last step ends what is left, the trampoline at the end (`end` in reaper.rs). Then count what is
//! still alive from `/proc`. A stop never reports done over a survivor: [`Stopped::survivors`] is
//! what the kernel still shows, plus one for a run that lost track of its processes
//! ([`crate::group`]).
//!
//! | Step | Default wait after |
//! |---|---|
//! | `SIGINT` to every member | 30 s |
//! | `SIGTERM` to every member | 10 s |
//! | freeze, then `SIGKILL` to every member | 2 s |
//! | the same until nobody is found, the trampoline stopped first and killed last | 3 s, at most |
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
    /// After the kill, for the kernel to finish and the trampoline to exit.
    pub kill: Duration,
    /// The longest the last step takes, for a run that is still there. A busy machine needs more than
    /// two seconds to end one that starts a program for each it loses.
    pub last: Duration,
}

impl Default for Ladder {
    fn default() -> Self {
        Self {
            interrupt: Duration::from_secs(30),
            terminate: Duration::from_secs(10),
            kill: Duration::from_secs(2),
            last: Duration::from_secs(3),
        }
    }
}

impl Ladder {
    /// The longest a stop takes.
    #[must_use]
    pub fn bound(&self) -> Duration {
        self.interrupt + self.terminate + self.kill + self.last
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
        // Its trampoline started something after the last look, or something does not die.
        let run = Arc::clone(tracker);
        let until = tokio::time::Instant::now() + ladder.last;
        let ended =
            tokio::task::spawn_blocking(move || crate::reaper::end(&run, ladder.last)).await;
        if ended.is_err() {
            tracing::warn!("the last step of a stop did not finish");
        }
        // The trampoline was killed just now: on a busy machine it takes its time to die, and until
        // then it counts as a survivor.
        let left = until.saturating_duration_since(tokio::time::Instant::now());
        gone_within(tracker, left.max(TICK * 5)).await;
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
