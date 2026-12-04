//! Step 9's other half: a statement still running when the call ends is cancelled on the server.
//! [`CancelGuard`] holds the cancel (a second connection that runs `pg_cancel_backend` or
//! `KILL QUERY` on the first one's session). It runs when the deadline passes ([`CancelGuard::fire`])
//! and when the call's future is dropped mid-statement (the tunnel request was cancelled): its
//! `Drop` hands the cancel to the runtime and records it in the executor's [`Cancels`], so a
//! kill can wait for it ([`Cancels::settle_where`]). `fire` records it the same way before it
//! waits, so a call dropped mid-cancel leaves it in [`Cancels`] too. A statement that finished
//! disarms it.
//!
//! A cancel answers `true` only once the server shows the session no longer running a
//! statement: a kill that cannot confirm that counts the statement as a survivor, never done.
//! Each cancel carries the [`Tag`] of its call (project and run), so a project or run kill counts
//! its own. The outcomes are shared: a settle never takes a cancel out of [`Cancels`], so two kills
//! at once both count it, and a kill dropped while it waits loses nothing.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::watch;

/// How long a cancel may take.
pub const CANCEL_DEADLINE: Duration = Duration::from_secs(5);

/// How long the cancel's own connection (dial and login) may take.
pub const CANCEL_CONNECT: Duration = Duration::from_secs(2);

/// How often a cancel asks the server again whether the statement is still running.
pub const CANCEL_RECHECK: Duration = Duration::from_millis(100);

/// How long a cancel that did not confirm counts as a survivor before it is forgotten: the
/// longest call deadline (`bma_broker::limits::DEADLINE_MS`). Past it the server's own timeout,
/// which every Postgres statement runs under (`statement_timeout`), has ended it. A MySQL write
/// is not covered by `max_execution_time`: a MySQL cancel carries a recheck, which runs again
/// instead of the failure being forgotten, and only a confirmation removes it.
pub const FAILED_KEPT: Duration = Duration::from_secs(600);

/// The most failures kept: older ones go first.
const FAILED_MAX: usize = 1024;

type Task = Pin<Box<dyn Future<Output = bool> + Send>>;

/// Makes the cancel again: a MySQL failure is checked (and cancelled) again before it is
/// forgotten.
pub type Recheck = Arc<dyn Fn() -> Task + Send + Sync>;

/// The call a cancel belongs to: its request's `project.id` and `actor.run`. An untagged cancel
/// (no project) is counted by every kill.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tag {
    /// The project.
    pub project: Option<String>,
    /// The run.
    pub run: Option<String>,
}

/// The tag of `request`'s cancels.
#[must_use]
pub fn tag_of(request: &crate::message::ExecRequest) -> Tag {
    Tag {
        project: Some(request.project.id.clone()),
        run: request.actor.run.clone(),
    }
}

/// The cancels handed to the runtime and not yet confirmed: running, or ended without
/// confirming. Shared by an executor and its siblings; cloning shares it. [`Cancels::tagged`]
/// gives a handle whose cancels carry one call's [`Tag`].
#[derive(Clone, Default)]
pub struct Cancels {
    inner: Arc<Mutex<Pending>>,
    tag: Tag,
}

impl std::fmt::Debug for Cancels {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cancels")
            .field("tag", &self.tag)
            .finish_non_exhaustive()
    }
}

struct Entry {
    tag: Tag,
    /// `None` while the cancel runs, then whether it confirmed.
    outcome: watch::Receiver<Option<bool>>,
    /// When it ended without confirming.
    failed_at: Option<tokio::time::Instant>,
    recheck: Option<Recheck>,
}

#[derive(Default)]
struct Pending {
    /// Every cancel handed to the runtime, ever.
    handed: u64,
    entries: Vec<Entry>,
}

/// Runs `task` on `runtime`, bounded by [`CANCEL_DEADLINE`]; the receiver tells its outcome.
fn run(runtime: &tokio::runtime::Handle, task: Task) -> watch::Receiver<Option<bool>> {
    let (tell, told) = watch::channel(None);
    runtime.spawn(async move {
        let gone = tokio::time::timeout(CANCEL_DEADLINE, task)
            .await
            .unwrap_or(false);
        let _ = tell.send(Some(gone));
    });
    told
}

impl Pending {
    /// Forgets confirmed cancels; dates the failures; a failure older than [`FAILED_KEPT`] is
    /// checked again when it has a recheck, else forgotten; the oldest past [`FAILED_MAX`] go.
    fn tidy(&mut self, now: tokio::time::Instant) {
        let runtime = tokio::runtime::Handle::try_current().ok();
        self.entries.retain_mut(|entry| {
            let outcome = *entry.outcome.borrow();
            match outcome {
                Some(true) => return false,
                Some(false) if entry.failed_at.is_none() => entry.failed_at = Some(now),
                _ => {}
            }
            let Some(at) = entry.failed_at else {
                return true;
            };
            if now.saturating_duration_since(at) <= FAILED_KEPT {
                return true;
            }
            match (&entry.recheck, &runtime) {
                (Some(recheck), Some(runtime)) => {
                    entry.outcome = run(runtime, recheck());
                    entry.failed_at = None;
                    true
                }
                (Some(_), None) => true,
                (None, _) => false,
            }
        });
        let failed = self
            .entries
            .iter()
            .filter(|e| e.failed_at.is_some())
            .count();
        let mut over = failed.saturating_sub(FAILED_MAX);
        self.entries.retain(|entry| {
            let drop = over > 0 && entry.failed_at.is_some();
            over -= usize::from(drop);
            !drop
        });
    }
}

impl Cancels {
    fn pending(&self) -> std::sync::MutexGuard<'_, Pending> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The same cancels, recording those it hands over with `tag`.
    #[must_use]
    pub fn tagged(&self, tag: Tag) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            tag,
        }
    }

    /// How many cancels were handed to the runtime so far.
    #[must_use]
    pub fn handed(&self) -> u64 {
        self.pending().handed
    }

    /// Hands `task` to the runtime and records it with this handle's tag. `None` outside a
    /// runtime (nothing can run it then).
    fn spawn(&self, task: Task, recheck: Option<Recheck>) -> Option<watch::Receiver<Option<bool>>> {
        let runtime = tokio::runtime::Handle::try_current().ok()?;
        let outcome = run(&runtime, task);
        let mut pending = self.pending();
        pending.tidy(tokio::time::Instant::now());
        pending.handed = pending.handed.saturating_add(1);
        pending.entries.push(Entry {
            tag: self.tag.clone(),
            outcome: outcome.clone(),
            failed_at: None,
            recheck,
        });
        Some(outcome)
    }

    /// [`Cancels::settle_where`] over every cancel.
    pub async fn settle(&self, bound: Duration) -> usize {
        self.settle_where(bound, &|_| true).await
    }

    /// Waits, at most `bound` in all, for the cancels whose tag `within` admits. Answers how many
    /// of them are not confirmed gone: still running at the bound, or failed in the last
    /// [`FAILED_KEPT`] (a MySQL one until a recheck confirms it). Nothing is taken out while it
    /// waits: a concurrent settle counts the same, and dropping this one loses nothing.
    pub async fn settle_where(
        &self,
        bound: Duration,
        within: &(dyn Fn(&Tag) -> bool + Sync),
    ) -> usize {
        let until = tokio::time::Instant::now() + bound;
        let waiting: Vec<watch::Receiver<Option<bool>>> = {
            let mut pending = self.pending();
            pending.tidy(tokio::time::Instant::now());
            pending
                .entries
                .iter()
                .filter(|entry| within(&entry.tag))
                .map(|entry| entry.outcome.clone())
                .collect()
        };
        for mut outcome in waiting {
            let _ = tokio::time::timeout_at(until, outcome.wait_for(Option::is_some)).await;
        }
        let mut pending = self.pending();
        pending.tidy(tokio::time::Instant::now());
        pending
            .entries
            .iter()
            .filter(|entry| within(&entry.tag))
            .count()
    }
}

/// Cancels a running statement unless disarmed.
pub struct CancelGuard {
    task: Option<Task>,
    recheck: Option<Recheck>,
    cancels: Cancels,
}

impl CancelGuard {
    /// Arms `cancel`, recorded in `cancels` (with its tag) if it is ever handed to the runtime.
    /// It is not polled until it fires.
    pub fn new(cancel: impl Future<Output = bool> + Send + 'static, cancels: &Cancels) -> Self {
        Self {
            task: Some(Box::pin(cancel)),
            recheck: None,
            cancels: cancels.clone(),
        }
    }

    /// [`CancelGuard::new`] with a recheck that a failure runs again instead of being forgotten
    /// (MySQL: a write is not bounded by the server's own timeout).
    #[must_use]
    pub fn with_recheck(mut self, recheck: Recheck) -> Self {
        self.recheck = Some(recheck);
        self
    }

    /// The statement finished: nothing to cancel.
    pub fn disarm(&mut self) {
        self.task = None;
    }

    /// Cancels now and waits for it, at most [`CANCEL_DEADLINE`]. The cancel runs on the runtime
    /// and is recorded in [`Cancels`] before the wait: if this call is dropped meanwhile (a kill),
    /// a settle still waits for it.
    pub async fn fire(mut self) {
        let recheck = self.recheck.take();
        if let Some(mut outcome) = self
            .task
            .take()
            .and_then(|task| self.cancels.spawn(task, recheck))
        {
            let _ = outcome.wait_for(Option::is_some).await;
        }
    }
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        let recheck = self.recheck.take();
        if let Some(task) = self.task.take()
            && self.cancels.spawn(task, recheck).is_some()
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
#[path = "guard_tests.rs"]
mod tests;
