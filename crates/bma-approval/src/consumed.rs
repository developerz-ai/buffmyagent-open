//! `consumed.redb`: the single-use ledger on disk. Request nonces, `ExecRequest.id` values and
//! statement nonces until `exp` plus 120 s, and task-scope use counters. A transaction commits
//! durably before the request is sent, so a replay after a crash or a restart is still refused.
//! A purge drops what is past its life and keeps the latest `until` it dropped: anything that
//! ends no later counts as consumed, so a clock set back never makes a dropped record usable.
//!
//! It also anchors the trust files: the SHA-256 of the last `pins.json` and `gates.json` this
//! helper wrote ([`crate::store::TrustDir`]). A deleted file, or an older file sealed under the same
//! key and copied back, no longer matches its anchor and is read as tampered. And it keeps the
//! highest version seen of each sealed item ([`Consumed::highest_seen`]), which no purge drops.

use std::path::Path;

use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};

use crate::before::Before;
use crate::ledger::{Consumption, Ledger};
use crate::reason::{Reason, Refusal};

const ONCE: TableDefinition<&str, u64> = TableDefinition::new("once");
const USES: TableDefinition<&str, (u32, u64)> = TableDefinition::new("uses");
const ANCHORS: TableDefinition<&str, &str> = TableDefinition::new("anchors");
/// One row, [`DROPPED`]: the latest `until` a purge dropped.
const PURGED: TableDefinition<&str, u64> = TableDefinition::new("purged");
const DROPPED: &str = "until";
const VERSIONS: TableDefinition<&str, u64> = TableDefinition::new("versions");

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
    /// Opens `path`, creating it with its tables.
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
        txn.open_table(PURGED).map_err(unreadable)?;
        txn.open_table(VERSIONS).map_err(unreadable)?;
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
    /// runs `write` only when `file`'s anchor is `expected` and what lies at `path` is the file it was
    /// recorded for, then records the SHA-256 hex `write` returns. `None` expects no anchor and no
    /// file. `Ok(false)` when they are not, or when `write` failed: nothing is recorded, and what lay
    /// at `path` is there again ([`Before`]), so that the file and its anchor stay a pair and the next
    /// write finds one it can replace.
    ///
    /// # Errors
    ///
    /// The ledger cannot be written.
    pub fn replace_anchored(
        &self,
        file: &str,
        path: &Path,
        expected: Option<&str>,
        write: impl FnOnce() -> Option<String>,
    ) -> Result<bool, Refusal> {
        let txn = self.db.begin_write().map_err(unreadable)?;
        let (before, sha256) = {
            let mut anchors = txn.open_table(ANCHORS).map_err(unreadable)?;
            let current = anchors
                .get(file)
                .map_err(unreadable)?
                .map(|entry| entry.value().to_owned());
            let before = Before::of(path).map_err(unreadable)?;
            if current.as_deref() != expected || !before.has_anchor(expected) {
                return Ok(false);
            }
            let Some(sha256) = write() else {
                before.put_back();
                return Ok(false);
            };
            if let Err(error) = anchors.insert(file, sha256.as_str()) {
                before.put_back();
                return Err(unreadable(error));
            }
            (before, sha256)
        };
        if let Err(error) = txn.commit() {
            // Held until the file is back, so that no other write comes in between. A ledger that takes
            // no writer any more has no other.
            let _writer = self.db.begin_write();
            let is_moved = self
                .anchor(file)
                .is_ok_and(|now| now.as_deref() != expected);
            let is_ours = Before::of(path).is_ok_and(|now| now.has_anchor(Some(&sha256)));
            if is_ours && !is_moved {
                before.put_back();
            }
            return Err(unreadable(error));
        }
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

    /// Records that `version` of `item` was seen, and returns the highest version seen of it, this
    /// one included. Written only when `version` is the highest.
    ///
    /// # Errors
    ///
    /// The ledger cannot be read or written.
    pub fn highest_seen(&self, item: &str, version: u64) -> Result<u64, Refusal> {
        let read = self.db.begin_read().map_err(unreadable)?;
        let table = read.open_table(VERSIONS).map_err(unreadable)?;
        let held = table.get(item).map_err(unreadable)?.map(|v| v.value());
        if let Some(held) = held.filter(|held| *held >= version) {
            return Ok(held);
        }
        let txn = self.db.begin_write().map_err(unreadable)?;
        let highest = {
            let mut table = txn.open_table(VERSIONS).map_err(unreadable)?;
            // Read again: another call may have written since.
            let held = table.get(item).map_err(unreadable)?.map(|v| v.value());
            let highest = held.unwrap_or(0).max(version);
            table.insert(item, highest).map_err(unreadable)?;
            highest
        };
        txn.commit().map_err(unreadable)?;
        Ok(highest)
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

    /// Drops every record past its `until`, and keeps the latest `until` it dropped.
    ///
    /// # Errors
    ///
    /// The ledger cannot be written.
    pub fn purge(&self, now: u64) -> Result<(), Refusal> {
        let txn = self.db.begin_write().map_err(unreadable)?;
        {
            let mut purged = txn.open_table(PURGED).map_err(unreadable)?;
            let before = dropped_until(&purged)?;
            let mut latest = before;
            let mut keep = |until: u64| {
                let kept = until >= now;
                if !kept {
                    latest = latest.max(Some(until));
                }
                kept
            };
            let mut once = txn.open_table(ONCE).map_err(unreadable)?;
            once.retain(|_, until| keep(until)).map_err(unreadable)?;
            let mut uses = txn.open_table(USES).map_err(unreadable)?;
            uses.retain(|_, (_, until)| keep(until))
                .map_err(unreadable)?;
            if let Some(latest) = latest.filter(|_| latest != before) {
                purged.insert(DROPPED, latest).map_err(unreadable)?;
            }
        }
        txn.commit().map_err(unreadable)
    }
}

/// The latest `until` a purge dropped, if any did.
fn dropped_until(purged: &impl ReadableTable<&'static str, u64>) -> Result<Option<u64>, Refusal> {
    let found = purged.get(DROPPED).map_err(unreadable)?;
    Ok(found.map(|entry| entry.value()))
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
            // What ends no later than a dropped record may be that record.
            let ends = consumption
                .task
                .as_ref()
                .map_or(consumption.until, |task| task.until.min(consumption.until));
            let dropped = dropped_until(&txn.open_table(PURGED).map_err(unreadable)?)?;
            if dropped.is_some_and(|dropped| ends <= dropped) {
                return Err(replayed);
            }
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

#[cfg(test)]
#[path = "consumed_tests.rs"]
mod tests;
