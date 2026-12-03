//! Step 9's other half: a statement still running when the call ends is cancelled on the server.
//! [`CancelGuard`] holds the cancel (a second connection that runs `pg_cancel_backend` or
//! `KILL QUERY` on the first one's session). It runs when the deadline passes ([`CancelGuard::fire`])
//! and when the call's future is dropped mid-statement (the tunnel request was cancelled): its
//! `Drop` hands the cancel to the runtime and records it in the executor's [`Cancels`], so a
//! kill can wait for it ([`Cancels::settle`]). A statement that finished disarms it.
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
    running: Vec<JoinHandle<bool>>,
    failed: usize,
}

impl Cancels {
    fn pending(&self) -> std::sync::MutexGuard<'_, Pending> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records `handle`, first settling the cancels that already ended: one that confirmed its
    /// statement gone is forgotten, one that did not is counted until a settle reports it.
    fn push(&self, handle: JoinHandle<bool>) {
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
        pending.failed += failed;
        pending.running.push(handle);
    }

    /// Waits, at most `bound` in all, for every pending cancel. Answers how many statements
    /// were not confirmed gone: a cancel that failed, or one still running at the bound (it keeps
    /// running; the next settle does not see it again).
    pub async fn settle(&self, bound: Duration) -> usize {
        let (running, mut unconfirmed) = {
            let mut pending = self.pending();
            (
                std::mem::take(&mut pending.running),
                std::mem::take(&mut pending.failed),
            )
        };
        let until = tokio::time::Instant::now() + bound;
        for handle in running {
            match tokio::time::timeout_at(until, handle).await {
                Ok(Ok(true)) => {}
                _ => unconfirmed += 1,
            }
        }
        unconfirmed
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

    /// Cancels now and waits for it, at most [`CANCEL_DEADLINE`].
    pub async fn fire(mut self) {
        if let Some(task) = self.task.take() {
            let _ = tokio::time::timeout(CANCEL_DEADLINE, task).await;
        }
    }
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        if let (Some(task), Ok(runtime)) = (self.task.take(), tokio::runtime::Handle::try_current())
        {
            let handle = runtime.spawn(async move {
                tokio::time::timeout(CANCEL_DEADLINE, task)
                    .await
                    .unwrap_or(false)
            });
            self.cancels.push(handle);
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
        // Each is counted once: the next settle has nothing left.
        assert_eq!(cancels.settle(Duration::from_millis(200)).await, 0);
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
}
