//! The sweep of keyed objects: data keys (`dk/…`), stored token envelopes (`oauth/…`) and the
//! tombstones of abandoned candidates (`abandoned/…`), each named
//! `<prefix>/<org>/<secret>/<version>/<dk id>` and each judged against its secret's pointer.
//!
//! # What may be deleted
//!
//! An object 10 minutes old that the pointer does not name. A token envelope and a tombstone are
//! written once, so the store's date is their age. A data key is written again by every re-wrap
//! (an org key rotation re-wraps all of an org's), so its age is the seal time it carries
//! (`dk_object.rs`): one the store dates young is read for it, unless the pointer names it, which
//! keeps it whatever its age. That read is paid only for candidates and leftovers. Three cases:
//!
//! - The pointer is destroyed, or at or past the object's version: the pointer only moves
//!   forward, so it can never name the object. Deleted.
//! - The pointer names it: kept, always.
//! - The pointer is behind the object's version (or there is none): the object is a candidate an
//!   `activate` could still name. `activate` takes no candidate older than 8 minutes, but that
//!   is a wall-clock fence: a slow key service, a paused replica or a clock a few minutes behind
//!   crosses it. So the sweep fences the
//!   candidate exactly as `abandon` does (abandon.rs) before it deletes: the tombstone
//!   `abandoned/…`, create-only, then a compare-and-swap of the pointer on the generation it
//!   knows, writing the same bytes. An activation that read the pointer before the swap loses
//!   its own swap, reads again and finds the tombstone; one that reads after finds the tombstone.
//!   If the sweep's swap loses, the pointer moved, perhaps to this candidate: it is left for the
//!   next run. In no order does a pointer name a key the sweep deleted.
//!
//! # What it costs
//!
//! Every active data key is older than 10 minutes, so judging each by a read of its pointer
//! would be one read per secret per run. Instead `active/` is listed once per run (the listing
//! carries each pointer's generation), and the replica remembers what it read of a pointer at a
//! generation. A pointer is read only when its listed generation is not the remembered one. A
//! pointer remembered at the listed generation is as good as a fresh read: every decision above
//! is either safe at any later time, or goes through the compare-and-swap on that generation.

use std::collections::HashMap;
use std::sync::Mutex;

use bma_keysvc::{Generation, Listed, Precondition};
use bma_types::{Code, ItemId, OrgId};
use bma_vault::managed::names::{active_object, parse_data_key_object};
use bma_vault::managed::{DkId, ManagedAddress, Pointer, PointerState};

use crate::metrics::bump;
use crate::names::abandoned_object;
use crate::store::Put;
use crate::{ManagedVault, dk_object, locked};

/// The most pointers a replica remembers for its sweep (about 30 MB). Past it the memory is
/// emptied and fills again: it saves reads, and nothing rests on it.
const MAX_REMEMBERED: usize = 262_144;

type Secret = (OrgId, ItemId);

/// What this replica's sweep read of each pointer, with the generation it read.
pub(crate) type Remembered = Mutex<HashMap<Secret, (Generation, Pointer)>>;

/// One run's listing of `active/`: the generation of every pointer in scope.
pub(crate) struct Listing(HashMap<Secret, Generation>);

fn scoped(prefix: &str, org: Option<OrgId>) -> String {
    org.map_or_else(|| format!("{prefix}/"), |org| format!("{prefix}/{org}/"))
}

/// The address and data key id of `<prefix>/<org>/<secret>/<version>/<dk id>`. `None` for a name
/// this crate did not write.
fn keyed(prefix: &str, listed: &Listed) -> Option<(ManagedAddress, DkId)> {
    parse_data_key_object(&listed.name.as_str().replacen(prefix, "dk", 1)).ok()
}

impl ManagedVault {
    /// Lists `active/` once: the pointers of one org, or of every org.
    pub(crate) fn list_pointers(&self, org: Option<OrgId>) -> Result<Listing, Code> {
        let mut found = HashMap::new();
        self.store.each(&scoped("active", org), |listed| {
            let mut parts = listed.name.as_str().split('/').skip(1);
            let secret = (
                parts.next().and_then(|org| org.parse().ok()),
                parts.next().and_then(|secret| secret.parse().ok()),
            );
            if let ((Some(org), Some(secret)), None) = (secret, parts.next()) {
                found.insert((org, secret), listed.generation);
            }
            Ok(())
        })?;
        Ok(Listing(found))
    }

    /// The pointer of a secret as this run knows it: remembered at the generation listed, else
    /// read. A secret the listing does not hold is read too: its pointer is newer than the
    /// listing, or it has none.
    fn swept_pointer(
        &self,
        listing: &Listing,
        secret: Secret,
    ) -> Result<Option<(Pointer, Generation)>, Code> {
        if let Some(listed) = listing.0.get(&secret)
            && let Some((generation, pointer)) = locked(&self.sweep_pointers)?.get(&secret)
            && generation == listed
        {
            return Ok(Some((pointer.clone(), *generation)));
        }
        bump(&self.metrics.sweep_pointer_reads);
        let read = self.read_pointer(secret.0, secret.1)?;
        let mut remembered = locked(&self.sweep_pointers)?;
        if remembered.len() >= MAX_REMEMBERED {
            remembered.clear();
        }
        match &read {
            Some((pointer, generation)) => {
                remembered.insert(secret, (*generation, pointer.clone()));
            }
            None => {
                remembered.remove(&secret);
            }
        }
        Ok(read)
    }

    /// Objects named `<prefix>/<org>/<secret>/<version>/<dk id>`.
    pub(crate) fn sweep_keyed(
        &self,
        prefix: &str,
        org: Option<OrgId>,
        pointers: &mut Listing,
    ) -> Result<u64, Code> {
        let now = self.now();
        let ttl = self.limits.candidate_ttl_secs;
        self.sweep_pages(&scoped(prefix, org), |listed| {
            // A name this crate did not write is left alone.
            let Some((address, dk_id)) = keyed(prefix, listed) else {
                return Ok(false);
            };
            let young = now < listed.created_at.saturating_add(ttl);
            if young
                && !(prefix == "dk" && self.sealed_long_ago(listed, &address, &dk_id, pointers)?)
            {
                return Ok(false);
            }
            self.delete_unless_named(listed, &address, &dk_id, pointers)
        })
    }

    /// Whether a data key object the store dates young was sealed `candidate_ttl_secs` ago or
    /// more: it was written again since (re-wrapped), and its age is the seal time it carries.
    /// One the pointer names is not read: it stays whatever its age. Content this crate did not
    /// write says nothing, and waits for the store's own date.
    fn sealed_long_ago(
        &self,
        listed: &Listed,
        address: &ManagedAddress,
        dk_id: &DkId,
        pointers: &Listing,
    ) -> Result<bool, Code> {
        let pointer = self.swept_pointer(pointers, (address.org, address.secret))?;
        let named = pointer.is_some_and(|(pointer, _)| {
            pointer.state == PointerState::Active
                && pointer.version == address.version
                && pointer.dk_id == *dk_id
        });
        if named {
            return Ok(false);
        }
        let Some(object) = self.store.get(listed.name.as_str())? else {
            return Ok(false);
        };
        let ttl = self.limits.candidate_ttl_secs;
        Ok(dk_object::decode(&object.bytes)
            .is_ok_and(|stored| self.now() >= stored.sealed_at.saturating_add(ttl)))
    }

    /// Deletes one old object unless the pointer names it or may still come to name it: see the
    /// module comment.
    fn delete_unless_named(
        &self,
        listed: &Listed,
        address: &ManagedAddress,
        dk_id: &DkId,
        pointers: &mut Listing,
    ) -> Result<bool, Code> {
        let secret = (address.org, address.secret);
        let pointer = self.swept_pointer(pointers, secret)?;
        let behind = match &pointer {
            Some((pointer, _)) if pointer.state == PointerState::Destroyed => false,
            Some((pointer, _)) if pointer.version == address.version => {
                if pointer.dk_id == *dk_id {
                    return Ok(false);
                }
                false
            }
            Some((pointer, _)) => pointer.version < address.version,
            None => true,
        };
        if behind && !self.fence(address, dk_id, pointer.as_ref(), pointers)? {
            return Ok(false);
        }
        // Nothing can name it any more, whatever was written to it since the listing.
        self.store.delete(listed.name.as_str())?;
        Ok(true)
    }

    /// Makes sure no `activate` names this candidate from now on. `false`: the pointer moved
    /// since this run read it, and nothing is known; the tombstone that was written is removed
    /// by `abandon` or by a later sweep when the pointer turns out to name the candidate.
    fn fence(
        &self,
        address: &ManagedAddress,
        dk_id: &DkId,
        pointer: Option<&(Pointer, Generation)>,
        pointers: &mut Listing,
    ) -> Result<bool, Code> {
        let secret = (address.org, address.secret);
        // Create-only: already there after an `abandon` or an earlier run, which is as good.
        self.store.put(
            &abandoned_object(address, dk_id),
            b"swept",
            Precondition::CreateOnly,
        )?;
        let (pointer, precondition) = match pointer {
            Some((pointer, generation)) => (pointer.clone(), Precondition::Matches(*generation)),
            None => (Pointer::NOTHING, Precondition::CreateOnly),
        };
        let name = active_object(address.org, address.secret);
        match self.store.put(&name, &pointer.to_bytes()?, precondition)? {
            Put::Done(generation) => {
                // The next candidate of this secret in this run swaps on the new generation.
                pointers.0.insert(secret, generation);
                locked(&self.sweep_pointers)?.insert(secret, (generation, pointer));
                bump(&self.metrics.sweep_fenced);
                Ok(true)
            }
            Put::Conflict => {
                pointers.0.remove(&secret);
                locked(&self.sweep_pointers)?.remove(&secret);
                Ok(false)
            }
        }
    }

    /// Tombstones of abandoned candidates, named like the key objects they fence. One goes when
    /// the pointer reached or passed its version, or when it is as old as a nonce may get: its
    /// candidate was deleted when it was written, or is deleted by this sweep.
    pub(crate) fn sweep_abandoned(
        &self,
        org: Option<OrgId>,
        pointers: &Listing,
    ) -> Result<u64, Code> {
        let now = self.now();
        let kept = self.limits.once_max_ttl_secs;
        self.sweep_pages(&scoped("abandoned", org), |listed| {
            let Some((address, _)) = keyed("abandoned", listed) else {
                return Ok(false);
            };
            let old = now >= listed.created_at.saturating_add(kept);
            let passed = || {
                self.swept_pointer(pointers, (address.org, address.secret))
                    .map(|read| read.is_some_and(|(pointer, _)| pointer.version >= address.version))
            };
            if old || passed()? {
                return self
                    .store
                    .delete_if(listed.name.as_str(), listed.generation);
            }
            Ok(false)
        })
    }
}
