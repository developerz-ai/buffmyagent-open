//! The index of live handles and the enrolment's byte budget.
//!
//! Bytes are reserved before they are written, under the index lock, so two writers racing past
//! the budget cannot both get in: the second evicts the oldest finished handle or is refused.
//! Expiry and eviction remove the entry here first; the store deletes the file after the lock is
//! let go.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;

use bma_exec::HandleOwner;
use bma_types::Code;

use crate::provider::ObjectRef;
use crate::scan::Meta;

/// Where a handle's bytes are.
#[derive(Clone, Debug)]
pub(crate) enum Body {
    /// Sealed chunks in a file of the store, with the file's identity when it was written.
    Local { path: PathBuf, file_id: FileId },
    /// One object at the project's file provider.
    File(ObjectRef),
}

/// The device and inode a handle file had when it was written (zero where the platform has none).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FileId {
    pub dev: u64,
    pub ino: u64,
}

/// One live handle.
#[derive(Clone, Debug)]
pub(crate) struct Entry {
    pub id: String,
    pub owner: HandleOwner,
    pub body: Body,
    pub content_type: String,
    pub created: u64,
    pub expires: u64,
    pub meta: Arc<Meta>,
}

impl Entry {
    /// Bytes this entry counts against the local budget.
    pub(crate) fn local_bytes(&self) -> u64 {
        match self.body {
            Body::Local { .. } => self.meta.bytes,
            Body::File(_) => 0,
        }
    }
}

/// Live handles, oldest first.
#[derive(Debug, Default)]
pub(crate) struct Index {
    entries: HashMap<String, Entry>,
    order: VecDeque<String>,
    held: u64,
    reserved: u64,
}

impl Index {
    /// Removes and returns every entry expired at `now`.
    pub(crate) fn expire(&mut self, now: u64) -> Vec<Entry> {
        self.take_where(|entry| entry.expires <= now)
    }

    /// The entry `id` when `owner` made it and it is alive at `now`. Anything else is `None`, so
    /// every miss is the same miss.
    pub(crate) fn find(&self, owner: &HandleOwner, id: &str, now: u64) -> Option<&Entry> {
        self.entries
            .get(id)
            .filter(|entry| entry.owner == *owner && now < entry.expires)
    }

    /// Reserves `size` bytes under `limit`, evicting the oldest finished handles until it fits.
    ///
    /// # Errors
    ///
    /// `X_HOST_RESPONSE_TOO_LARGE` when `size` alone is over `limit`; `X_HELPER_BUSY` when the
    /// rest is held by writes still in flight.
    pub(crate) fn reserve(&mut self, size: u64, limit: u64) -> Result<Vec<Entry>, Code> {
        if size > limit {
            return Err(Code::HostResponseTooLarge);
        }
        let mut evicted = Vec::new();
        while self.held + self.reserved + size > limit {
            let Some(oldest) = self.oldest_local() else {
                self.restore(evicted);
                return Err(Code::HelperBusy);
            };
            if let Some(entry) = self.remove(&oldest) {
                evicted.push(entry);
            }
        }
        self.reserved += size;
        Ok(evicted)
    }

    fn oldest_local(&self) -> Option<String> {
        self.order
            .iter()
            .find(|id| self.entries.get(*id).is_some_and(|e| e.local_bytes() > 0))
            .cloned()
    }

    /// Puts back what a refused reservation took out, oldest first, as it was.
    fn restore(&mut self, evicted: Vec<Entry>) {
        for entry in evicted.into_iter().rev() {
            self.held += entry.local_bytes();
            self.order.push_front(entry.id.clone());
            self.entries.insert(entry.id.clone(), entry);
        }
    }

    /// Gives back `size` reserved bytes that were not used.
    pub(crate) fn release(&mut self, size: u64) {
        self.reserved = self.reserved.saturating_sub(size);
    }

    /// Turns `reserved` bytes into the finished `entry`.
    pub(crate) fn commit(&mut self, entry: Entry, reserved: u64) {
        self.release(reserved);
        self.held += entry.local_bytes();
        self.order.push_back(entry.id.clone());
        self.entries.insert(entry.id.clone(), entry);
    }

    /// Removes `id`.
    pub(crate) fn remove(&mut self, id: &str) -> Option<Entry> {
        let entry = self.entries.remove(id)?;
        self.order.retain(|other| other != id);
        self.held = self.held.saturating_sub(entry.local_bytes());
        Some(entry)
    }

    /// Removes and returns every entry `select` picks.
    pub(crate) fn take_where(&mut self, select: impl Fn(&Entry) -> bool) -> Vec<Entry> {
        let ids: Vec<String> = self
            .order
            .iter()
            .filter(|id| self.entries.get(*id).is_some_and(&select))
            .cloned()
            .collect();
        ids.iter().filter_map(|id| self.remove(id)).collect()
    }

    /// Bytes held by finished local handles.
    pub(crate) fn held(&self) -> u64 {
        self.held
    }
}
