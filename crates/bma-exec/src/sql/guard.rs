//! Step 9's other half: a statement still running when the call ends is cancelled on the server.
//! [`CancelGuard`] holds the cancel (a second connection that runs `pg_cancel_backend` or
//! `KILL QUERY` on the first one's session). It runs when the deadline passes ([`CancelGuard::fire`])
//! and when the call's future is dropped mid-statement (the tunnel request was cancelled): its
//! `Drop` hands the cancel to the runtime and records it in the executor's [`Cancels`], so a
//! kill can wait for it ([`Cancels::settle`]). `fire` records it the same way before it waits, so
//! a call dropped mid-cancel leaves it in [`Cancels`] too. A statement that finished disarms it.
//!
//! A cancel answers `true` only once the server shows the session no longer running a
//! statement: a kill that cannot confirm that counts the statement as a survivor, never done.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use futures_util::FutureExt;
use tokio::task::JoinHandle;

/// How long a cancel may take.
pub const CANCEL_DEADLINE: Duration = Duration::from_secs(5);

/// How long the cancel's own connection (dial and login) may take.
pub const CANCEL_CONNECT: Duration = Duration::from_secs(2);

/// How often a cancel asks the server again whether the statement is still running.
pub const CANCEL_RECHECK: Duration = Duration::from_millis(100);

/// How long a cancel that did not confirm counts as a survivor: the longest call deadline
/// (`bma_broker::limits::DEADLINE_MS`). Past it the server's own timeout, which every statement
/// is run under (`statement_timeout`, MySQL's `max_execution_time` for a `SELECT`), has ended it.
/// A MySQL write is not covered by `max_execution_time`: an old failure of one is forgotten too.
pub const FAILED_KEPT: Duration = Duration::from_secs(600);

/// The most failures kept: older ones go first.
const FAILED_MAX: usize = 1024;

type Task = Pin<Box<dyn Future<Output = bool> + Send>>;

/// The cancels that dropped calls handed to the runtime and that may still be running, and the
/// count of those that already ended without confirming. Shared by an executor and its siblings;
/// cloning shares it.
#[derive(Clone, Debug, Default)]
pub struct Cancels {
    inner: Arc<Mutex<Pending>>,
}

#[derive(Debug, Default)]
struct Pending {
    /// Every cancel handed to the runtime, ever.
    handed: u64,
    running: Vec<JoinHandle<bool>>,
    /// When each cancel that did not confirm ended.
    failed: Vec<tokio::time::Instant>,
}

impl Pending {
    /// Forgets failures older than [`FAILED_KEPT`], and the oldest past [`FAILED_MAX`].
    fn age(&mut self, now: tokio::time::Instant) {
        self.failed
            .retain(|at| now.saturating_duration_since(*at) <= FAILED_KEPT);
        let over = self.failed.len().saturating_sub(FAILED_MAX);
        self.failed.drain(..over);
    }
}

impl Cancels {
    fn pending(&self) -> std::sync::MutexGuard<'_, Pending> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records `handle`, first settling the cancels that already ended: one that confirmed its
    /// statement gone is forgotten, one that did not is counted as a failure until it ages out.
    fn push(&self, handle: JoinHandle<bool>) {
        let now = tokio::time::Instant::now();
        let mut pending = self.pending();
        let mut failed = 0;
        pending.running.retain_mut(|handle| {
            if !handle.is_finished() {
                return true;
            }
            if !matches!((&mut *handle).now_or_never(), Some(Ok(true))) {
                failed += 1;
            }
            false
        });
        pending.failed.extend(std::iter::repeat_n(now, failed));
        pending.age(now);
        pending.handed = pending.handed.saturating_add(1);
        pending.running.push(handle);
    }

    /// How many cancels were handed to the runtime so far.
    #[must_use]
    pub fn handed(&self) -> u64 {
        self.pending().handed
    }

    /// Hands `task` to the runtime, bounded by [`CANCEL_DEADLINE`], and records it. `None`
    /// outside a runtime (nothing can run it then).
    fn spawn(&self, task: Task) -> Option<tokio::sync::oneshot::Receiver<bool>> {
        let runtime = tokio::runtime::Handle::try_current().ok()?;
        let (tell, told) = tokio::sync::oneshot::channel();
        let handle = runtime.spawn(async move {
            let gone = tokio::time::timeout(CANCEL_DEADLINE, task)
                .await
                .unwrap_or(false);
            let _ = tell.send(gone);
            gone
        });
        self.push(handle);
        Some(told)
    }

    /// Waits, at most `bound` in all, for every pending cancel. Answers how many statements
    /// are not confirmed gone: a cancel that failed in the last [`FAILED_KEPT`], or one still
    /// running at the bound. Nothing is forgotten by being reported: a failure leaves only by
    /// age, a running cancel only once it ends (confirmed, or then counted as a failure), so a
    /// second kill counts the same survivors again.
    pub async fn settle(&self, bound: Duration) -> usize {
        let running = std::mem::take(&mut self.pending().running);
        let until = tokio::time::Instant::now() + bound;
        let mut still = Vec::new();
        let mut failed = 0;
        for mut handle in running {
            match tokio::time::timeout_at(until, &mut handle).await {
                Ok(Ok(true)) => {}
                Ok(_) => failed += 1,
                Err(_) => still.push(handle),
            }
        }
        let now = tokio::time::Instant::now();
        let mut pending = self.pending();
        pending.failed.extend(std::iter::repeat_n(now, failed));
        pending.age(now);
        let count = pending.failed.len() + still.len() + pending.running.len();
        pending.running.extend(still);
        count
    }
}

/// Cancels a running statement unless disarmed.
pub struct CancelGuard {
    task: Option<Task>,
    cancels: Cancels,
}

impl CancelGuard {
    /// Arms `cancel`, recorded in `cancels` if it is ever handed to the runtime. It is not polled
    /// until it fires.
    pub fn new(cancel: impl Future<Output = bool> + Send + 'static, cancels: &Cancels) -> Self {
        Self {
            task: Some(Box::pin(cancel)),
            cancels: cancels.clone(),
        }
    }

    /// The statement finished: nothing to cancel.
    pub fn disarm(&mut self) {
        self.task = None;
    }

    /// Cancels now and waits for it, at most [`CANCEL_DEADLINE`]. The cancel runs on the runtime
    /// and is recorded in [`Cancels`] before the wait: if this call is dropped meanwhile (a kill),
    /// a settle still waits for it.
    pub async fn fire(mut self) {
        if let Some(told) = self.task.take().and_then(|task| self.cancels.spawn(task)) {
            let _ = told.await;
        }
    }
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        if let Some(task) = self.task.take()
            && self.cancels.spawn(task).is_some()
        {
            tracing::debug!(target: "bma.stop", "sql: cancel handed to the runtime");
        }
    }
}

/// The time left until `until`.
#[must_use]
pub fn left(until: Instant) -> Duration {
    until.saturating_duration_since(Instant::now())
}

/// Whole milliseconds left until `until`, at least 1: a server timeout of 0 means none.
#[must_use]
pub fn left_ms(until: Instant) -> u128 {
    left(until).as_millis().max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dropped(cancels: &Cancels, outcome: Option<bool>) {
        let cancel = async move {
            match outcome {
                Some(gone) => gone,
                None => std::future::pending().await,
            }
        };
        drop(CancelGuard::new(cancel, cancels));
    }

    #[tokio::test]
    async fn a_kill_counts_every_cancel_not_confirmed_as_a_survivor() {
        let cancels = Cancels::default();
        dropped(&cancels, Some(true));
        dropped(&cancels, Some(false));
        dropped(&cancels, None);
        let mut disarmed = CancelGuard::new(async { false }, &cancels);
        disarmed.disarm();
        drop(disarmed);
        assert_eq!(cancels.settle(Duration::from_millis(200)).await, 2);
        // Neither statement is known gone: a second kill still counts both.
        assert_eq!(cancels.settle(Duration::from_millis(200)).await, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancel_running_at_the_bound_is_counted_until_it_ends() {
        let cancels = Cancels::default();
        let (tell, told) = tokio::sync::oneshot::channel::<bool>();
        drop(CancelGuard::new(
            async move { told.await.unwrap_or(false) },
            &cancels,
        ));
        assert_eq!(cancels.settle(Duration::from_millis(10)).await, 1);
        assert_eq!(cancels.settle(Duration::from_millis(10)).await, 1);
        // It confirms later: no survivor any more.
        tell.send(true).unwrap();
        assert_eq!(cancels.settle(Duration::from_millis(10)).await, 0);
    }

    #[tokio::test]
    async fn a_failed_cancel_is_kept_for_the_next_settle() {
        let cancels = Cancels::default();
        dropped(&cancels, Some(false));
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        // A later drop prunes only the confirmed ones.
        dropped(&cancels, Some(true));
        assert_eq!(cancels.settle(Duration::from_secs(5)).await, 1);
    }

    #[tokio::test]
    async fn a_fire_dropped_while_it_cancels_is_still_waited_for() {
        let cancels = Cancels::default();
        // The cancel never confirms; the call that fired it goes away mid-cancel (the kill).
        let guard = CancelGuard::new(std::future::pending(), &cancels);
        let firing = tokio::spawn(guard.fire());
        tokio::time::sleep(Duration::from_millis(20)).await;
        firing.abort();
        let _ = firing.await;
        assert_eq!(cancels.handed(), 1);
        assert_eq!(cancels.settle(Duration::from_millis(50)).await, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn an_old_failure_is_not_a_survivor_of_a_later_kill() {
        let cancels = Cancels::default();
        dropped(&cancels, Some(false));
        tokio::time::sleep(Duration::from_millis(20)).await;
        dropped(&cancels, Some(true));
        // Past the longest call, the server's own timeout ended that statement.
        tokio::time::sleep(FAILED_KEPT + Duration::from_secs(1)).await;
        assert_eq!(cancels.settle(Duration::from_secs(1)).await, 0);
    }
}
