//! The sweep (104/25 step 4, a and d): deletes what nothing names any more. Run by the sidecar on
//! a timer and by 112's keeper job.
//!
//! - A data key object (`dk/…`) or a stored token envelope (`oauth/…`) that the pointer does not
//!   name and that is 10 minutes old: a candidate nobody activated, or a loser.
//! - A `consumed/…` marker past the horizon after which `seal` takes no entry that old.
//! - An `approvals/…` or `released/…` marker past the longest life a nonce may have.
//! - An `abandoned/…` tombstone whose version the pointer reached or passed (nothing of that
//!   version can activate any more), or one older than that same longest life.
//!
//! It never deletes the object the pointer names. `activate` takes no candidate older than 8
//! minutes, so a key the sweep is about to delete is not about to become active.

use bma_keysvc::Listed;
use bma_types::{Code, OrgId};
use bma_vault::managed::names::parse_data_key_object;
use bma_vault::managed::{DkId, ManagedAddress, PointerState};

use crate::ManagedVault;
use crate::metrics::add;
use crate::names::OnceKind;

/// What one sweep deleted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SweepReport {
    /// Data key objects.
    pub data_keys: u64,
    /// Stored token envelopes.
    pub token_envelopes: u64,
    /// Single-use markers: consumed entries, approvals, releases, abandoned candidates.
    pub markers: u64,
}

fn scoped(prefix: &str, org: Option<OrgId>) -> String {
    org.map_or_else(|| format!("{prefix}/"), |org| format!("{prefix}/{org}/"))
}

impl ManagedVault {
    /// Sweeps one org, or every org.
    ///
    /// # Errors
    ///
    /// `X_SECRET_SOURCE_UNAVAILABLE` when the key store does not answer. What was deleted before
    /// stays deleted; run it again.
    pub fn sweep(&self, org: Option<OrgId>) -> Result<SweepReport, Code> {
        let limits = self.limits;
        let report = SweepReport {
            data_keys: self.sweep_keyed("dk", org)?,
            token_envelopes: self.sweep_keyed("oauth", org)?,
            markers: self.sweep_markers("consumed", org, limits.consumed_horizon_secs())?
                + OnceKind::ALL.iter().try_fold(0, |sum, kind| {
                    self.sweep_markers(kind.prefix(), org, limits.once_max_ttl_secs)
                        .map(|deleted| sum + deleted)
                })?
                + self.sweep_abandoned(org)?,
        };
        add(
            &self.metrics.swept,
            report.data_keys + report.token_envelopes + report.markers,
        );
        Ok(report)
    }

    /// Objects named `<prefix>/<org>/<secret>/<version>/<dk id>`.
    fn sweep_keyed(&self, prefix: &str, org: Option<OrgId>) -> Result<u64, Code> {
        let now = self.now();
        let mut deleted = 0;
        for listed in self.store.list(&scoped(prefix, org))? {
            let old = now
                >= listed
                    .created_at
                    .saturating_add(self.limits.candidate_ttl_secs);
            let as_data_key = listed.name.as_str().replacen(prefix, "dk", 1);
            // A name this crate did not write is left alone.
            let Ok((address, dk_id)) = parse_data_key_object(&as_data_key) else {
                continue;
            };
            if old && self.delete_unless_named(&listed, &address, &dk_id)? {
                deleted += 1;
            }
        }
        Ok(deleted)
    }

    /// Deletes one old object unless the pointer names it, or it was written again since the
    /// listing (an org key rotation re-wrapped it: it is young now, and `activate` may take it).
    fn delete_unless_named(
        &self,
        listed: &Listed,
        address: &ManagedAddress,
        dk_id: &DkId,
    ) -> Result<bool, Code> {
        let name = listed.name.as_str();
        let named = self
            .read_pointer(address.org, address.secret)?
            .is_some_and(|(pointer, _)| {
                pointer.state == PointerState::Active
                    && pointer.version == address.version
                    && pointer.dk_id == *dk_id
            });
        if named {
            return Ok(false);
        }
        let unchanged = self
            .store
            .get(name)?
            .is_some_and(|object| object.generation == listed.generation);
        if unchanged {
            self.store.delete(name)?;
        }
        Ok(unchanged)
    }

    /// Tombstones of abandoned candidates, named like the key objects they fence.
    fn sweep_abandoned(&self, org: Option<OrgId>) -> Result<u64, Code> {
        let now = self.now();
        let mut deleted = 0;
        for listed in self.store.list(&scoped("abandoned", org))? {
            let as_data_key = listed.name.as_str().replacen("abandoned", "dk", 1);
            let Ok((address, _)) = parse_data_key_object(&as_data_key) else {
                continue;
            };
            let old = now
                >= listed
                    .created_at
                    .saturating_add(self.limits.once_max_ttl_secs);
            let passed = || {
                self.read_pointer(address.org, address.secret)
                    .map(|read| read.is_some_and(|(pointer, _)| pointer.version >= address.version))
            };
            if old || passed()? {
                self.store.delete(listed.name.as_str())?;
                deleted += 1;
            }
        }
        Ok(deleted)
    }

    fn sweep_markers(&self, prefix: &str, org: Option<OrgId>, keep: u64) -> Result<u64, Code> {
        let now = self.now();
        let mut deleted = 0;
        for listed in self.store.list(&scoped(prefix, org))? {
            if now >= listed.created_at.saturating_add(keep) {
                self.store.delete(listed.name.as_str())?;
                deleted += 1;
            }
        }
        Ok(deleted)
    }
}
