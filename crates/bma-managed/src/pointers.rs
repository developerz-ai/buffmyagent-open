//! Pointers as each replica reads them (104/25 step 5). The pointer `active/<org>/<secret>` is
//! the one authority on which version opens; a replica keeps the last one it read, with the
//! object's generation, so the next read is conditional and cheap. A data key is cached only
//! inside the pointer entry it was read under: when the pointer moves, the key goes with it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use bma_keysvc::{Fetched, Generation, Object};
use bma_types::{Code, ItemId, OrgId};
use bma_vault::managed::names::active_object;
use bma_vault::managed::{DataKey, Pointer};

use crate::metrics::bump;
use crate::{ManagedVault, locked};

/// The most pointers kept. Past it the cache is emptied: it is a cache, and nothing rests on it.
const MAX_CACHED: usize = 4096;

struct Entry {
    pointer: Pointer,
    generation: Generation,
    read_at: u64,
    data_key: Option<Arc<DataKey>>,
}

/// One read of a pointer.
pub(crate) struct Seen {
    /// The pointer.
    pub(crate) pointer: Pointer,
    /// The generation of its object.
    pub(crate) generation: Generation,
    /// The data key read under that generation, if this replica has it.
    pub(crate) data_key: Option<Arc<DataKey>>,
}

/// Pointers in memory, by org and secret.
#[derive(Default)]
pub(crate) struct PointerCache(Mutex<HashMap<(OrgId, ItemId), Entry>>);

impl ManagedVault {
    /// The pointer of a secret straight from the store, for a writer. `None`: never activated.
    pub(crate) fn read_pointer(
        &self,
        org: OrgId,
        secret: ItemId,
    ) -> Result<Option<(Pointer, Generation)>, Code> {
        bump(&self.metrics.pointer_reads);
        self.store
            .get(&active_object(org, secret))?
            .map(|object| Ok((Pointer::from_bytes(&object.bytes)?, object.generation)))
            .transpose()
    }

    /// The pointer for opening. With `always` a conditional read is made on every call; without
    /// it a pointer read less than `pointer_reuse_secs` ago is reused.
    ///
    /// `X_SECRET_REVOKED` when the secret has no pointer.
    pub(crate) fn pointer_for_use(
        &self,
        org: OrgId,
        secret: ItemId,
        always: bool,
    ) -> Result<Seen, Code> {
        let now = self.now();
        let cached = locked(&self.pointers.0)?.get(&(org, secret)).map(|entry| {
            let seen = Seen {
                pointer: entry.pointer.clone(),
                generation: entry.generation,
                data_key: entry.data_key.clone(),
            };
            (seen, entry.read_at)
        });
        let name = active_object(org, secret);
        let read = match cached {
            Some((seen, read_at))
                if !always && now < read_at.saturating_add(self.limits.pointer_reuse_secs) =>
            {
                bump(&self.metrics.pointer_cache_hits);
                return Ok(seen);
            }
            Some((seen, _)) => {
                bump(&self.metrics.pointer_reads);
                match self.store.get_if_changed(&name, seen.generation)? {
                    Fetched::Unchanged => {
                        self.touch_pointer(org, secret, seen.generation, now)?;
                        return Ok(seen);
                    }
                    Fetched::Changed(object) => Some(object),
                    Fetched::Missing => None,
                }
            }
            None => {
                bump(&self.metrics.pointer_reads);
                self.store.get(&name)?
            }
        };
        let Some(object) = read else {
            locked(&self.pointers.0)?.remove(&(org, secret));
            return Err(Code::SecretRevoked);
        };
        self.remember_pointer(org, secret, &object, now)
    }

    fn touch_pointer(
        &self,
        org: OrgId,
        secret: ItemId,
        generation: Generation,
        now: u64,
    ) -> Result<(), Code> {
        if let Some(entry) = locked(&self.pointers.0)?.get_mut(&(org, secret))
            && entry.generation == generation
        {
            entry.read_at = now;
        }
        Ok(())
    }

    fn remember_pointer(
        &self,
        org: OrgId,
        secret: ItemId,
        object: &Object,
        now: u64,
    ) -> Result<Seen, Code> {
        let pointer = Pointer::from_bytes(&object.bytes)?;
        let mut cache = locked(&self.pointers.0)?;
        if cache.len() >= MAX_CACHED {
            cache.clear();
        }
        // A new entry: whatever data key was cached under the older generation is dropped.
        cache.insert(
            (org, secret),
            Entry {
                pointer: pointer.clone(),
                generation: object.generation,
                read_at: now,
                data_key: None,
            },
        );
        Ok(Seen {
            pointer,
            generation: object.generation,
            data_key: None,
        })
    }

    /// Keeps a data key beside the pointer generation it was read under, and nowhere else.
    pub(crate) fn remember_data_key(
        &self,
        org: OrgId,
        secret: ItemId,
        generation: Generation,
        data_key: &Arc<DataKey>,
    ) -> Result<(), Code> {
        if let Some(entry) = locked(&self.pointers.0)?.get_mut(&(org, secret))
            && entry.generation == generation
        {
            entry.data_key = Some(data_key.clone());
        }
        Ok(())
    }

    /// Drops what this replica remembers of some secrets of an org (`POST /v1/evict`). It makes
    /// the 5 s case immediate; security never rests on it.
    ///
    /// # Errors
    ///
    /// `X_SECRET_SOURCE_UNAVAILABLE` if the cache cannot be locked.
    pub fn evict(&self, org: OrgId, secrets: &[ItemId]) -> Result<(), Code> {
        let mut cache = locked(&self.pointers.0)?;
        for secret in secrets {
            cache.remove(&(org, *secret));
        }
        Ok(())
    }

    /// Drops every pointer, data key and org key of an org from this replica's memory.
    ///
    /// # Errors
    ///
    /// As [`Self::evict`].
    pub fn evict_org(&self, org: OrgId) -> Result<(), Code> {
        locked(&self.pointers.0)?.retain(|(cached, _), _| *cached != org);
        self.forget_org_keys(org)
    }
}
