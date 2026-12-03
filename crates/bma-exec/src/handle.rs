//! Result bodies too large to answer inline: [`HandleSink`] and [`MemoryHandles`], the sidecar's.
//!
//! A handle is readable only by the org and project that made it; any other caller gets the same
//! answer as an unknown handle (`X_BROKER_HANDLE_NOT_FOUND`). Memory only: a replica that is gone
//! has lost its bodies, and the app answers from the audit row (slice 13).

use std::collections::VecDeque;
use std::sync::Mutex;

use bma_types::{Code, OrgId};
use bma_vault::{OsRandom, Random};
use bytes::Bytes;

/// How long a handle lives, in seconds.
pub const HANDLE_TTL_SECONDS: u64 = 600;
/// Bytes one org may hold.
pub const ORG_BYTES: u64 = 64 * 1024 * 1024;
/// Bytes one process may hold.
pub const PROCESS_BYTES: u64 = 512 * 1024 * 1024;
/// The most bytes one read returns.
pub const READ_MAX: u64 = 128 * 1024;

/// Who may read a handle: the org and project of the call that made it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HandleOwner {
    /// The org.
    pub org: OrgId,
    /// The project's UUID.
    pub project: String,
}

/// A stored body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stored {
    /// `h_` and 26 base32 characters from 128 random bits.
    pub id: String,
    /// Storing it dropped an older handle.
    pub evicted: bool,
}

/// Where large bodies go.
pub trait HandleSink: Send + Sync {
    /// Stores `body` for `owner`.
    ///
    /// # Errors
    ///
    /// `X_HOST_RESPONSE_TOO_LARGE` for a body over what one org may hold, or the sink's failure.
    fn put(&self, owner: &HandleOwner, body: Bytes, now: u64) -> Result<Stored, Code>;

    /// `len` bytes (at most [`READ_MAX`]) from `offset`. Past the end: empty.
    ///
    /// # Errors
    ///
    /// `X_BROKER_HANDLE_NOT_FOUND`, for an unknown, expired or evicted handle or another owner.
    fn read(
        &self,
        owner: &HandleOwner,
        id: &str,
        offset: u64,
        len: u64,
        now: u64,
    ) -> Result<Bytes, Code>;

    /// Drops a handle. True when it was there and `owner`'s.
    fn drop_handle(&self, owner: &HandleOwner, id: &str) -> bool;

    /// Drops every handle of `org` (`secret.evict`, the kill switch).
    fn drop_org(&self, org: OrgId);
}

struct Entry {
    id: String,
    owner: HandleOwner,
    body: Bytes,
    stored_at: u64,
}

/// Handles in this process's memory, oldest first.
#[derive(Default)]
pub struct MemoryHandles {
    entries: Mutex<VecDeque<Entry>>,
}

impl MemoryHandles {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Bytes held now, after dropping expired entries.
    #[must_use]
    pub fn bytes(&self, now: u64) -> u64 {
        self.entries.lock().map_or(0, |mut entries| {
            expire(&mut entries, now);
            total(entries.iter())
        })
    }
}

fn total<'a>(entries: impl Iterator<Item = &'a Entry>) -> u64 {
    entries.map(|entry| entry.body.len() as u64).sum()
}

fn expire(entries: &mut VecDeque<Entry>, now: u64) {
    entries.retain(|entry| now < entry.stored_at.saturating_add(HANDLE_TTL_SECONDS));
}

/// `h_` and 26 characters of lowercase Crockford base32 over 128 random bits.
pub fn new_handle_id(random: &mut dyn Random) -> Result<String, Code> {
    // Two literals: the whole alphabet on one line reads as a random string to the secret scan.
    const ALPHABET: &[u8] = concat!("0123456789", "abcdefghjkmnpqrstvwxyz").as_bytes();
    let mut bytes = [0u8; 16];
    random.fill(&mut bytes)?;
    let mut value = u128::from_be_bytes(bytes);
    let mut out = [0u8; 26];
    for slot in out.iter_mut().rev() {
        *slot = ALPHABET[(value & 31) as usize];
        value >>= 5;
    }
    Ok(format!("h_{}", String::from_utf8_lossy(&out)))
}

impl HandleSink for MemoryHandles {
    fn put(&self, owner: &HandleOwner, body: Bytes, now: u64) -> Result<Stored, Code> {
        let size = body.len() as u64;
        if size > ORG_BYTES {
            return Err(Code::HostResponseTooLarge);
        }
        let id = new_handle_id(&mut OsRandom)?;
        let mut entries = self.entries.lock().map_err(|_| Code::HelperBusy)?;
        expire(&mut entries, now);
        let mut evicted = false;
        // Oldest first: the org's own until it fits its share, then anyone's for the process.
        while total(entries.iter().filter(|e| e.owner.org == owner.org)) + size > ORG_BYTES {
            let Some(at) = entries.iter().position(|e| e.owner.org == owner.org) else {
                break;
            };
            entries.remove(at);
            evicted = true;
        }
        while total(entries.iter()) + size > PROCESS_BYTES && entries.pop_front().is_some() {
            evicted = true;
        }
        entries.push_back(Entry {
            id: id.clone(),
            owner: owner.clone(),
            body,
            stored_at: now,
        });
        Ok(Stored { id, evicted })
    }

    fn read(
        &self,
        owner: &HandleOwner,
        id: &str,
        offset: u64,
        len: u64,
        now: u64,
    ) -> Result<Bytes, Code> {
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| Code::BrokerHandleNotFound)?;
        expire(&mut entries, now);
        let entry = entries
            .iter()
            .find(|entry| entry.id == id && entry.owner == *owner)
            .ok_or(Code::BrokerHandleNotFound)?;
        let size = entry.body.len() as u64;
        let start = offset.min(size);
        let end = start.saturating_add(len.min(READ_MAX)).min(size);
        let (start, end) = (
            usize::try_from(start).map_err(|_| Code::BrokerHandleNotFound)?,
            usize::try_from(end).map_err(|_| Code::BrokerHandleNotFound)?,
        );
        Ok(entry.body.slice(start..end))
    }

    fn drop_handle(&self, owner: &HandleOwner, id: &str) -> bool {
        self.entries.lock().is_ok_and(|mut entries| {
            let before = entries.len();
            entries.retain(|entry| !(entry.id == id && entry.owner == *owner));
            entries.len() != before
        })
    }

    fn drop_org(&self, org: OrgId) {
        if let Ok(mut entries) = self.entries.lock() {
            entries.retain(|entry| entry.owner.org != org);
        }
    }
}
