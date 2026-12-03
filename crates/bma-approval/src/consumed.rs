//! `consumed.redb`: the single-use ledger on disk. Request nonces, `ExecRequest.id` values and
//! statement nonces until `exp` plus 120 s, and task-scope use counters. A transaction commits
//! durably before the request is sent, so a replay after a crash or a restart is still refused.
//!
//! It also anchors the trust files: the SHA-256 of the last `pins.json` and `gates.json` this
//! helper wrote ([`crate::store::TrustDir`]). A deleted file, or an older file sealed under the same
//! key and copied back, no longer matches its anchor and is read as tampered.

use std::path::Path;

use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};

use crate::ledger::{Consumption, Ledger};
use crate::reason::{Reason, Refusal};

const ONCE: TableDefinition<&str, u64> = TableDefinition::new("once");
const USES: TableDefinition<&str, (u32, u64)> = TableDefinition::new("uses");
const ANCHORS: TableDefinition<&str, &str> = TableDefinition::new("anchors");

/// The ledger file.
pub struct Consumed {
    db: Database,
}

impl std::fmt::Debug for Consumed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Consumed(..)")
    }
}

fn unreadable<E>(_: E) -> Refusal {
    Refusal::approval(Reason::Replayed)
}

impl Consumed {
    /// Opens `path`, creating it with both tables.
    ///
    /// # Errors
    ///
    /// The file cannot be opened or is not a ledger: every gated call refuses until it can.
    pub fn open(path: &Path) -> Result<Self, Refusal> {
        let db = Database::create(path).map_err(unreadable)?;
        let txn = db.begin_write().map_err(unreadable)?;
        txn.open_table(ONCE).map_err(unreadable)?;
        txn.open_table(USES).map_err(unreadable)?;
        txn.open_table(ANCHORS).map_err(unreadable)?;
        txn.commit().map_err(unreadable)?;
        Ok(Self { db })
    }

    /// The SHA-256 hex last recorded for a trust file, if any.
    ///
    /// # Errors
    ///
    /// The ledger cannot be read.
    pub fn anchor(&self, file: &str) -> Result<Option<String>, Refusal> {
        let txn = self.db.begin_read().map_err(unreadable)?;
        let table = txn.open_table(ANCHORS).map_err(unreadable)?;
        let found = table.get(file).map_err(unreadable)?;
        Ok(found.map(|entry| entry.value().to_owned()))
    }

    /// Compare and swap: inside one write transaction (which no other writer can interleave),
    /// runs `write` only when `file`'s anchor is `expected`, then records the SHA-256 hex `write`
    /// returns. `Ok(false)` when the anchor moved or `write` failed: nothing is recorded.
    ///
    /// # Errors
    ///
    /// The ledger cannot be written.
    pub fn replace_anchored(
        &self,
        file: &str,
        expected: &str,
        write: impl FnOnce() -> Option<String>,
    ) -> Result<bool, Refusal> {
        let txn = self.db.begin_write().map_err(unreadable)?;
        {
            let mut anchors = txn.open_table(ANCHORS).map_err(unreadable)?;
            let current = anchors
                .get(file)
                .map_err(unreadable)?
                .map(|entry| entry.value().to_owned());
            if current.as_deref() != Some(expected) {
                return Ok(false);
            }
            let Some(sha256) = write() else {
                return Ok(false);
            };
            anchors.insert(file, sha256.as_str()).map_err(unreadable)?;
        }
        txn.commit().map_err(unreadable)?;
        Ok(true)
    }

    /// Records the SHA-256 hex of a trust file just written.
    ///
    /// # Errors
    ///
    /// The ledger cannot be written.
    pub fn set_anchor(&self, file: &str, sha256: &str) -> Result<(), Refusal> {
        let txn = self.db.begin_write().map_err(unreadable)?;
        txn.open_table(ANCHORS)
            .map_err(unreadable)?
            .insert(file, sha256)
            .map_err(unreadable)?;
        txn.commit().map_err(unreadable)
    }

    /// Removes one single-use `key`: only for a request id admitted and then refused before
    /// anything of it was sent (`bma_exec::Admission::release`). Never for a nonce or a
    /// statement, which a proof has spent.
    ///
    /// # Errors
    ///
    /// The ledger cannot be written; the key stays, so the id stays a replay.
    pub fn release(&self, key: &str) -> Result<(), Refusal> {
        let txn = self.db.begin_write().map_err(unreadable)?;
        txn.open_table(ONCE)
            .map_err(unreadable)?
            .remove(key)
            .map_err(unreadable)?;
        txn.commit().map_err(unreadable)
    }

    /// Drops every record past its `until`.
    ///
    /// # Errors
    ///
    /// The ledger cannot be written.
    pub fn purge(&self, now: u64) -> Result<(), Refusal> {
        let txn = self.db.begin_write().map_err(unreadable)?;
        {
            let mut once = txn.open_table(ONCE).map_err(unreadable)?;
            once.retain(|_, until| until >= now).map_err(unreadable)?;
            let mut uses = txn.open_table(USES).map_err(unreadable)?;
            uses.retain(|_, (_, until)| until >= now)
                .map_err(unreadable)?;
        }
        txn.commit().map_err(unreadable)
    }
}

impl Ledger for Consumed {
    fn seen(&self, key: &str) -> Result<bool, Refusal> {
        let txn = self.db.begin_read().map_err(unreadable)?;
        let table = txn.open_table(ONCE).map_err(unreadable)?;
        Ok(table.get(key).map_err(unreadable)?.is_some())
    }

    fn uses(&self, key: &str) -> Result<u32, Refusal> {
        let txn = self.db.begin_read().map_err(unreadable)?;
        let table = txn.open_table(USES).map_err(unreadable)?;
        let found = table.get(key).map_err(unreadable)?;
        Ok(found.map_or(0, |entry| entry.value().0))
    }

    fn commit(&self, consumption: &Consumption) -> Result<(), Refusal> {
        let replayed = Refusal::approval(Reason::Replayed);
        let txn = self.db.begin_write().map_err(unreadable)?;
        {
            let mut once = txn.open_table(ONCE).map_err(unreadable)?;
            for key in &consumption.once {
                if once
                    .insert(key.as_str(), consumption.until)
                    .map_err(unreadable)?
                    .is_some()
                {
                    return Err(replayed);
                }
            }
            if let Some(task) = &consumption.task {
                let mut uses = txn.open_table(USES).map_err(unreadable)?;
                let used = uses
                    .get(task.key.as_str())
                    .map_err(unreadable)?
                    .map_or(0, |entry| entry.value().0);
                if used >= task.max_uses {
                    return Err(replayed);
                }
                uses.insert(task.key.as_str(), (used + 1, task.until))
                    .map_err(unreadable)?;
            }
        }
        // An early return above drops `txn` uncommitted: nothing of a refused call is written.
        txn.commit().map_err(unreadable)
    }
}
