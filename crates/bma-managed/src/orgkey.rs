//! Org keys: made at an org's first seal, kept in memory for 5 minutes, loaded from
//! `orgkeys/<org>` under the unwrap limits, and lazily re-wrapped when the root has a newer
//! version (104/25 steps 2, 8 and 11).
//!
//! The cache entry carries the generation of the object it was read from. A writer (`seal`,
//! `activate`, `rotate_org`) checks that generation against the store before it trusts the entry;
//! a reader re-reads once when a data key does not open, in case a rotation moved the object.
//!
//! One thread at a time loads an org's key on a replica: the others wait for it and take what it
//! put in memory, so calls that arrive together for one org cost one unwrap and none of them is
//! refused by the limit the first one just used. A key past its 5 minutes leaves memory at the
//! next access of any org's key and at every sweep tick, not only when its own org is asked for.

use std::collections::HashMap;
use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};
use std::sync::{Arc, Mutex};

use bma_keysvc::{Fetched, Generation, Object, Precondition};
use bma_types::{Code, OrgId};
use bma_vault::managed::names::org_key_object;
use bma_vault::managed::{OrgKey, org_key_aad};

use crate::metrics::{add, bump};
use crate::orgkey_object::{OrgKeyObject, OrgKeys};
use crate::store::{Put, root_version_of};
use crate::{ManagedVault, locked};

struct Cached {
    keys: Arc<OrgKeys>,
    loaded_at: u64,
    /// The generation of the object these keys were unwrapped from: `keys.generation`, or the
    /// one before it when the load re-wrapped the key under a newer root.
    read_from: Generation,
}

/// How many loads of different orgs run at once on a replica. Two orgs that share a lock only
/// wait for each other.
const LOAD_LOCKS: usize = 32;

/// Org keys in memory, by org, and the locks that make a load single-flight.
#[derive(Default)]
pub(crate) struct OrgKeyCache {
    keys: Mutex<HashMap<OrgId, Cached>>,
    loading: [Mutex<()>; LOAD_LOCKS],
}

impl OrgKeyCache {
    fn load_lock(&self, org: OrgId) -> &Mutex<()> {
        let hash = BuildHasherDefault::<DefaultHasher>::default().hash_one(org);
        // The remainder is below LOAD_LOCKS, so it fits and indexes.
        let slot = usize::try_from(hash % LOAD_LOCKS as u64).unwrap_or_default();
        &self.loading[slot]
    }
}

impl ManagedVault {
    /// The org's keys from memory. Every key past its 5 minutes, of any org, leaves memory here.
    fn cached_org_keys(&self, org: OrgId) -> Result<Option<Arc<OrgKeys>>, Code> {
        Ok(self.cached_entry(org)?.map(|(keys, _)| keys))
    }

    fn cached_entry(&self, org: OrgId) -> Result<Option<(Arc<OrgKeys>, Generation)>, Code> {
        let (now, kept) = (self.now(), self.limits.org_key_cache_secs);
        let mut cache = locked(&self.orgs.keys)?;
        cache.retain(|_, cached| now < cached.loaded_at.saturating_add(kept));
        Ok(cache
            .get(&org)
            .map(|cached| (cached.keys.clone(), cached.read_from)))
    }

    /// Drops every org key past its 5 minutes from memory: the sweep tick's part of step 2.
    pub(crate) fn forget_expired_org_keys(&self) -> Result<(), Code> {
        let (now, kept) = (self.now(), self.limits.org_key_cache_secs);
        locked(&self.orgs.keys)?.retain(|_, cached| now < cached.loaded_at.saturating_add(kept));
        Ok(())
    }

    /// How many orgs' keys are in memory now.
    pub(crate) fn org_keys_in_memory(&self) -> u64 {
        locked(&self.orgs.keys).map_or(0, |cache| cache.len() as u64)
    }

    /// Puts keys this replica just read or wrote into its cache.
    pub(crate) fn install_org_keys(&self, org: OrgId, keys: OrgKeys) -> Result<Arc<OrgKeys>, Code> {
        let read_from = keys.generation;
        self.install_read(org, keys, read_from)
    }

    fn install_read(
        &self,
        org: OrgId,
        keys: OrgKeys,
        read_from: Generation,
    ) -> Result<Arc<OrgKeys>, Code> {
        let keys = Arc::new(keys);
        let cached = Cached {
            keys: keys.clone(),
            loaded_at: self.now(),
            read_from,
        };
        locked(&self.orgs.keys)?.insert(org, cached);
        Ok(keys)
    }

    /// Drops an org's keys from memory.
    pub(crate) fn forget_org_keys(&self, org: OrgId) -> Result<(), Code> {
        locked(&self.orgs.keys)?.remove(&org);
        Ok(())
    }

    /// The org's keys for opening: from memory inside 5 minutes, else loaded.
    ///
    /// `X_SECRET_DECRYPT_FAILED` when the org has no key (it was destroyed), `X_HELPER_BUSY` over
    /// the unwrap limits.
    pub(crate) fn org_keys(&self, org: OrgId) -> Result<Arc<OrgKeys>, Code> {
        if let Some(keys) = self.cached_org_keys(org)? {
            bump(&self.metrics.org_key_cache_hits);
            return Ok(keys);
        }
        match self.store.get(&org_key_object(org))? {
            Some(object) => self.load_org_keys(org, &object, false),
            None => Err(Code::SecretDecryptFailed),
        }
    }

    /// The org's keys as the store holds them now, for a writer. `create` makes the org's first
    /// key when there is none; two replicas racing make one key.
    pub(crate) fn fresh_org_keys(&self, org: OrgId, create: bool) -> Result<Arc<OrgKeys>, Code> {
        let name = org_key_object(org);
        // `moved`: this replica has the key of an older generation, so the reload is not a load
        // "beyond the cache" (limiter.rs).
        let (found, moved) = match self.cached_org_keys(org)? {
            Some(keys) => match self.store.get_if_changed(&name, keys.generation)? {
                Fetched::Unchanged => return Ok(keys),
                Fetched::Changed(object) => (Some(object), true),
                Fetched::Missing => (None, true),
            },
            None => (self.store.get(&name)?, false),
        };
        match found {
            Some(object) => self.load_org_keys(org, &object, moved),
            None => {
                self.forget_org_keys(org)?;
                if create {
                    self.create_org_key(org)
                } else {
                    Err(Code::SecretDecryptFailed)
                }
            }
        }
    }

    /// After a data key did not open under `known`: the keys of a newer object, or `None` when
    /// the object has not moved (then the failure stands).
    pub(crate) fn newer_org_keys(
        &self,
        org: OrgId,
        known: &OrgKeys,
    ) -> Result<Option<Arc<OrgKeys>>, Code> {
        match self
            .store
            .get_if_changed(&org_key_object(org), known.generation)?
        {
            Fetched::Changed(object) => self.load_org_keys(org, &object, true).map(Some),
            Fetched::Unchanged | Fetched::Missing => Ok(None),
        }
    }

    fn create_org_key(&self, org: OrgId) -> Result<Arc<OrgKeys>, Code> {
        let name = org_key_object(org);
        let current = self.random(|random| OrgKey::generate(random))?;
        let object = OrgKeyObject {
            current: self.store.wrap(current.expose(), &org_key_aad(org)?)?,
            previous: None,
        };
        match self
            .store
            .put(&name, &object.to_bytes()?, Precondition::CreateOnly)?
        {
            Put::Done(generation) => self.install_org_keys(
                org,
                OrgKeys {
                    current,
                    previous: None,
                    object,
                    generation,
                },
            ),
            // Another replica made the org's key a moment ago: that one is the key.
            Put::Conflict => match self.store.get(&name)? {
                Some(object) => self.load_org_keys(org, &object, false),
                None => Err(Code::SecretSourceUnavailable),
            },
        }
    }

    /// Unwraps the keys of one read of the object, under the limits, one thread at a time per
    /// org: a thread that waited takes what the one before it loaded from the same read.
    fn load_org_keys(&self, org: OrgId, read: &Object, moved: bool) -> Result<Arc<OrgKeys>, Code> {
        let _loading = locked(self.orgs.load_lock(org))?;
        let newer;
        let (read, moved) = match self.cached_entry(org)? {
            Some((keys, read_from))
                if read_from == read.generation || keys.generation == read.generation =>
            {
                bump(&self.metrics.org_key_cache_hits);
                return Ok(keys);
            }
            // Another thread loaded another generation while this one waited: this thread's
            // read may be the older one (a rotation moved the object in between). One
            // conditional read says which: the keys in memory when they are the store's, so a
            // caller is not refused by the per-org rule while current keys sit in memory.
            Some((keys, _)) => match self
                .store
                .get_if_changed(&org_key_object(org), keys.generation)?
            {
                Fetched::Unchanged => {
                    bump(&self.metrics.org_key_cache_hits);
                    return Ok(keys);
                }
                Fetched::Changed(object) => {
                    newer = object;
                    (&newer, true)
                }
                Fetched::Missing => return Err(Code::SecretDecryptFailed),
            },
            None => (read, moved),
        };
        let mut object = OrgKeyObject::from_bytes(&read.bytes)?;
        let unwraps = if object.previous.is_some() { 2 } else { 1 };
        let now = self.now();
        if !self.limiter.admit(org, unwraps, now, &self.limits, moved)? {
            bump(&self.metrics.rate_limited);
            return Err(Code::HelperBusy);
        }
        add(&self.metrics.org_key_unwraps, u64::from(unwraps));
        let aad = org_key_aad(org)?;
        let unwrap = |stored: &[u8]| OrgKey::from_bytes(&self.store.unwrap(stored, &aad)?);
        let current = unwrap(&object.current)?;
        let previous = object.previous.as_deref().map(unwrap).transpose()?;
        // Only now: a load that failed is not the org's one load of these 10 s.
        self.limiter.loaded(org, now, &self.limits)?;
        let mut generation = read.generation;
        // Lazy, and tried again at the next load: a failure here costs nothing but the old wrap.
        if let Ok(Some((stored, written))) =
            self.rewrap_under_root(org, &current, &object, generation)
        {
            object.current = stored;
            generation = written;
            bump(&self.metrics.root_rewraps);
        }
        let keys = OrgKeys {
            current,
            previous,
            object,
            generation,
        };
        self.install_read(org, keys, read.generation)
    }

    /// Step 11: an org key wrapped under an older root version is wrapped again under the current
    /// one. Losing the compare-and-swap is fine: whoever won did the same, or rotated the key.
    fn rewrap_under_root(
        &self,
        org: OrgId,
        current: &OrgKey,
        object: &OrgKeyObject,
        generation: Generation,
    ) -> Result<Option<(Vec<u8>, Generation)>, Code> {
        if root_version_of(&object.current)? >= self.store.current_root()? {
            return Ok(None);
        }
        let stored = self.store.wrap(current.expose(), &org_key_aad(org)?)?;
        let next = OrgKeyObject {
            current: stored.clone(),
            previous: object.previous.clone(),
        };
        let put = self.store.put(
            &org_key_object(org),
            &next.to_bytes()?,
            Precondition::Matches(generation),
        )?;
        Ok(match put {
            Put::Done(written) => Some((stored, written)),
            Put::Conflict => None,
        })
    }
}
