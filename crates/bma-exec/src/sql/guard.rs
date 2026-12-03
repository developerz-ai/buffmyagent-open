//! Step 9's other half: a statement still running when the call ends is cancelled on the server.
//! [`CancelGuard`] holds the cancel (a second connection that runs `pg_cancel_backend` or
//! `KILL QUERY` on the first one's session). It runs when the deadline passes ([`CancelGuard::fire`])
//! and when the call's future is dropped mid-statement (the tunnel request was cancelled): its
//! `Drop` hands the cancel to the runtime. A statement that finished disarms it.

use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant};

/// How long a cancel may take.
pub const CANCEL_DEADLINE: Duration = Duration::from_secs(5);

type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Cancels a running statement unless disarmed.
pub struct CancelGuard {
    task: Option<Task>,
}

impl CancelGuard {
    /// Arms `cancel`. It is not polled until it fires.
    pub fn new(cancel: impl Future<Output = ()> + Send + 'static) -> Self {
        Self {
            task: Some(Box::pin(cancel)),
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
            runtime.spawn(async move {
                let _ = tokio::time::timeout(CANCEL_DEADLINE, task).await;
            });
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
