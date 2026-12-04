//! The sweep (104/25 step 4, a and d): deletes what nothing names any more. Run by the sidecar on
//! a timer, one replica at a time ([`ManagedVault::sweep_in_turn`]), and per org by 112's keeper
//! job.
//!
//! - A data key object (`dk/…`) or a stored token envelope (`oauth/…`) that the pointer does not
//!   name and that is 10 minutes old: a candidate nobody activated, or a loser (`sweep_keys.rs`).
//! - A `consumed/…` marker whose entry `seal` refuses as too old on every replica's clock, and
//!   by the same rule a `requests/…` marker (the setup link an entry was sealed for, 104/27).
//! - An `approvals/…` or `released/…` marker whose nonce is expired on every replica's clock.
//! - An `abandoned/…` tombstone whose version the pointer reached or passed (nothing of that
//!   version can activate any more), or one older than the longest life a nonce may have.
//! - A `locks/…` lease that expired and that its holder never released.
//!
//! It never deletes the object the pointer names.
//!
//! # Markers and clocks
//!
//! A marker is deleted by what it stores, never by the store's `created_at`: an approval's `exp`,
//! an entry's `entered_at`. The replica that took the nonce judged it by its own clock against
//! that same number, so the sweep uses the same comparison, `Limits::clock_margin_secs` later
//! (`Limits::nonce_dead`, `Limits::entry_dead`). A replica whose clock is behind the sweeper's by
//! less than the margin therefore refuses the nonce as expired before the sweeper forgets it.
//! `created_at` only decides when a marker is first read: one younger than the horizon is not
//! fetched, so a run costs one read per marker about to go, not one per marker.
//!
//! # Cost
//!
//! Each prefix is read page by page, at most `Limits::sweep_pages` pages per run; the next run
//! goes on from there, and starts over once a prefix was read to its end. `active/` is listed
//! once per run, and a pointer is read only when its listed generation is not the one this
//! replica remembers (`sweep_keys.rs`). A name under a prefix that is not a valid object name,
//! or a marker whose content this crate did not write, is left alone and counted
//! (`sweep_foreign`), never an error.

use bma_keysvc::{Listed, MAX_PAGE};
use bma_types::{Code, OrgId};

use crate::lease::lease_until;
use crate::metrics::{add, bump};
use crate::names::{OnceKind, SWEEP_LOCK};
use crate::{ManagedVault, locked};

/// What one sweep deleted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SweepReport {
    /// Data key objects.
    pub data_keys: u64,
    /// Stored token envelopes.
    pub token_envelopes: u64,
    /// Single-use markers: consumed entries, approvals, releases, abandoned candidates, and
    /// leases nobody released.
    pub markers: u64,
}

fn scoped(prefix: &str, org: Option<OrgId>) -> String {
    org.map_or_else(|| format!("{prefix}/"), |org| format!("{prefix}/{org}/"))
}

/// The number a marker stores: its content up to the first `.`, in decimal.
fn stored_number(bytes: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(bytes).ok()?;
    text.split('.').next()?.parse().ok()
}

impl ManagedVault {
    /// The timer's sweep of every org, by one replica at a time: it takes the lease
    /// `locks/sweep` for `every_secs` and keeps it to its expiry, so however many replicas tick,
    /// the store is swept about once per `every_secs`. `None`: another replica has this turn.
    /// Keys past their time in memory are dropped on every call, turn or not.
    ///
    /// # Errors
    ///
    /// As [`Self::sweep`].
    pub fn sweep_in_turn(&self, every_secs: u64) -> Result<Option<SweepReport>, Code> {
        self.forget_expired_keys()?;
        match self.lease_at(SWEEP_LOCK.to_owned(), every_secs) {
            Ok(lease) => {
                lease.keep();
                self.sweep(None).map(Some)
            }
            Err(Code::SecretLocked) => Ok(None),
            Err(code) => Err(code),
        }
    }

    /// Sweeps one org, or every org, up to the page budget of each prefix.
    ///
    /// # Errors
    ///
    /// `X_SECRET_SOURCE_UNAVAILABLE` when the key store does not answer. What was deleted before
    /// stays deleted; run it again (the prefix that failed starts over).
    pub fn sweep(&self, org: Option<OrgId>) -> Result<SweepReport, Code> {
        let limits = self.limits;
        let mut pointers = self.list_pointers(org)?;
        let report = SweepReport {
            data_keys: self.sweep_keyed("dk", org, &mut pointers)?,
            token_envelopes: self.sweep_keyed("oauth", org, &mut pointers)?,
            markers: self.sweep_markers(
                "consumed",
                org,
                limits.consumed_horizon_secs(),
                |entered_at, now| limits.entry_dead(entered_at, now),
            )? + self.sweep_markers(
                crate::seal_form::REQUESTS_PREFIX,
                org,
                limits.consumed_horizon_secs(),
                |entered_at, now| limits.entry_dead(entered_at, now),
            )? + OnceKind::ALL.iter().try_fold(0, |sum, kind| {
                self.sweep_markers(
                    kind.prefix(),
                    org,
                    limits.once_horizon_secs(),
                    |exp, now| limits.nonce_dead(exp, now),
                )
                .map(|deleted| sum + deleted)
            })? + self.sweep_abandoned(org, &pointers)?
                + self.sweep_locks(org)?,
        };
        add(
            &self.metrics.swept,
            report.data_keys + report.token_envelopes + report.markers,
        );
        Ok(report)
    }

    /// Reads `prefix` from where the last run stopped, at most the page budget, and calls
    /// `visit` on each object. Answers how many `visit` deleted.
    pub(crate) fn sweep_pages(
        &self,
        prefix: &str,
        mut visit: impl FnMut(&Listed) -> Result<bool, Code>,
    ) -> Result<u64, Code> {
        let size = self.limits.sweep_page_size.clamp(1, MAX_PAGE);
        let mut token = locked(&self.sweep_cursors)?.remove(prefix);
        let mut deleted = 0;
        for _ in 0..self.limits.sweep_pages.max(1) {
            let page = self.store.list_page(prefix, token.as_deref(), size)?;
            add(&self.metrics.sweep_foreign, page.skipped);
            for listed in &page.items {
                deleted += u64::from(visit(listed)?);
            }
            token = page.next;
            if token.is_none() {
                return Ok(deleted);
            }
        }
        if let Some(token) = token {
            locked(&self.sweep_cursors)?.insert(prefix.to_owned(), token);
        }
        Ok(deleted)
    }

    /// Markers that store the number their life is counted from. One older than `horizon` by
    /// the store's date is read, and deleted when `dead(stored, now)`.
    fn sweep_markers(
        &self,
        prefix: &str,
        org: Option<OrgId>,
        horizon: u64,
        dead: impl Fn(u64, u64) -> bool,
    ) -> Result<u64, Code> {
        let now = self.now();
        self.sweep_pages(&scoped(prefix, org), |listed| {
            if now < listed.created_at.saturating_add(horizon) {
                return Ok(false);
            }
            let name = listed.name.as_str();
            let Some(object) = self.store.get(name)? else {
                return Ok(false);
            };
            match stored_number(&object.bytes) {
                Some(stored) if dead(stored, now) => self.store.delete_if(name, object.generation),
                Some(_) => Ok(false),
                None => {
                    bump(&self.metrics.sweep_foreign);
                    Ok(false)
                }
            }
        })
    }

    /// Leases past their expiry that nobody released (a holder that crashed), and the margin.
    /// A held lease, and the sweep's own, are in the future and stay.
    fn sweep_locks(&self, org: Option<OrgId>) -> Result<u64, Code> {
        let now = self.now();
        self.sweep_pages(&scoped("locks", org), |listed| {
            let name = listed.name.as_str();
            let Some(object) = self.store.get(name)? else {
                return Ok(false);
            };
            match lease_until(&object.bytes) {
                Some(until) if self.limits.nonce_dead(until, now) => {
                    self.store.delete_if(name, object.generation)
                }
                Some(_) => Ok(false),
                None => {
                    bump(&self.metrics.sweep_foreign);
                    Ok(false)
                }
            }
        })
    }
}
