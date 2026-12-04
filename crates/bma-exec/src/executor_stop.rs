//! Stopping an [`Executor`]'s work (`104/19`, `105/14`): a drain of its pools, a cancel of one
//! actor's or grant's calls, an evict of cached values, and the settling of the server-side
//! cancels of SQL statements whose calls were dropped.

use bma_broker::Refusal;
use bma_broker::pool::DrainScope;

use crate::executor::Executor;
use crate::pools::DrainReport;
use crate::sql;
use crate::work::Cancel;

impl Executor {
    /// Closes the pooled entries in `scope`: idle ones at once, busy ones on release, and stops
    /// what still runs after the hard stop.
    pub async fn drain(&self, scope: &DrainScope) -> DrainReport {
        self.pools.drain(scope).await
    }

    /// Stops the queued and running calls of one actor or grant.
    ///
    /// # Errors
    ///
    /// `X_BROKER_REQUEST_INVALID` for a malformed cancel.
    pub fn cancel(&self, cancel: &Cancel) -> Result<usize, Refusal> {
        self.pools.cancel(cancel)
    }

    /// Drops every cached value of `items` (`secret.evict`).
    pub fn evict(&self, items: &[bma_types::ItemId]) {
        for item in items {
            self.cache.evict(*item);
        }
    }

    /// Drops every cached value (the kill switch, `105/14`). Siblings made by
    /// [`Executor::with_profile`] share the cache, so they lose it too.
    pub fn evict_all(&self) {
        self.cache.evict_all();
    }

    /// Waits, at most `bound`, for the server-side cancels of SQL statements whose calls were
    /// dropped (a cancelled tunnel request, the kill switch). Answers how many statements could
    /// not be confirmed gone from their server: a kill counts them as survivors.
    pub async fn settle_cancels(&self, bound: std::time::Duration) -> usize {
        self.cancels.settle(bound).await
    }

    /// [`Executor::settle_cancels`] for the cancels whose call `within` admits (its project and
    /// run): a project or run kill counts its own statements.
    pub async fn settle_cancels_where(
        &self,
        bound: std::time::Duration,
        within: &(dyn Fn(&sql::CancelTag) -> bool + Sync),
    ) -> usize {
        self.cancels.settle_where(bound, within).await
    }

    /// How many server-side cancels this executor and its siblings handed to the runtime so far
    /// (a statement past its deadline, a dropped call), for `doctor` and tests.
    #[must_use]
    pub fn cancels_handed(&self) -> u64 {
        self.cancels.handed()
    }
}
