//! Org keys: made at an org's first seal, kept in memory for 5 minutes, loaded from
//! `orgkeys/<org>` under the unwrap limits, and lazily re-wrapped when the root has a newer
//! version (104/25 steps 2, 8 and 11).
//!
//! The cache entry carries the generation of the object it was read from. A writer (`seal`,
//! `activate`, `rotate_org`) checks that generation against the store before it trusts the entry;
//! a reader re-reads once when a data key does not open, in case a rotation moved the object.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use bma_keysvc::{Fetched, Object, Precondition};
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
}

/// Org keys in memory, by org.
#[derive(Default)]
pub(crate) struct OrgKeyCache(Mutex<HashMap<OrgId, Cached>>);

impl ManagedVault {
    fn cached_org_keys(&self, org: OrgId) -> Result<Option<Arc<OrgKeys>>, Code> {
        let now = self.now();
        let mut cache = locked(&self.orgs.0)?;
        let live = cache
            .get(&org)
            .filter(|cached| {
                now < cached
                    .loaded_at
                    .saturating_add(self.limits.org_key_cache_secs)
            })
            .map(|cached| cached.keys.clone());
        if live.is_none() {
            // Past its 5 minutes: the key leaves memory now, not at the next load.
            cache.remove(&org);
        }
        Ok(live)
    }

    /// Puts keys this replica just read or wrote into its cache.
    pub(crate) fn install_org_keys(&self, org: OrgId, keys: OrgKeys) -> Result<Arc<OrgKeys>, Code> {
        let keys = Arc::new(keys);
        let cached = Cached {
            keys: keys.clone(),
            loaded_at: self.now(),
        };
        locked(&self.orgs.0)?.insert(org, cached);
        Ok(keys)
    }

    /// Drops an org's keys from memory.
    pub(crate) fn forget_org_keys(&self, org: OrgId) -> Result<(), Code> {
        locked(&self.orgs.0)?.remove(&org);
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
            Some(object) => self.load_org_keys(org, &object),
            None => Err(Code::SecretDecryptFailed),
        }
    }

    /// The org's keys as the store holds them now, for a writer. `create` makes the org's first
    /// key when there is none; two replicas racing make one key.
    pub(crate) fn fresh_org_keys(&self, org: OrgId, create: bool) -> Result<Arc<OrgKeys>, Code> {
        let name = org_key_object(org);
        let found = match self.cached_org_keys(org)? {
            Some(keys) => match self.store.get_if_changed(&name, keys.generation)? {
                Fetched::Unchanged => return Ok(keys),
                Fetched::Changed(object) => Some(object),
                Fetched::Missing => None,
            },
            None => self.store.get(&name)?,
        };
        match found {
            Some(object) => self.load_org_keys(org, &object),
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
            Fetched::Changed(object) => self.load_org_keys(org, &object).map(Some),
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
                Some(object) => self.load_org_keys(org, &object),
                None => Err(Code::SecretSourceUnavailable),
            },
        }
    }

    /// Unwraps the keys of one read of the object, under the limits.
    fn load_org_keys(&self, org: OrgId, read: &Object) -> Result<Arc<OrgKeys>, Code> {
        let mut object = OrgKeyObject::from_bytes(&read.bytes)?;
        let unwraps = if object.previous.is_some() { 2 } else { 1 };
        if !self.limiter.admit(org, unwraps, self.now(), &self.limits)? {
            bump(&self.metrics.rate_limited);
            return Err(Code::HelperBusy);
        }
        add(&self.metrics.org_key_unwraps, u64::from(unwraps));
        let aad = org_key_aad(org)?;
        let unwrap = |stored: &[u8]| OrgKey::from_bytes(&self.store.unwrap(stored, &aad)?);
        let current = unwrap(&object.current)?;
        let previous = object.previous.as_deref().map(unwrap).transpose()?;
        let mut generation = read.generation;
        // Lazy, and tried again at the next load: a failure here costs nothing but the old wrap.
        if let Ok(Some((stored, written))) =
            self.rewrap_under_root(org, &current, &object, generation)
        {
            object.current = stored;
            generation = written;
            bump(&self.metrics.root_rewraps);
        }
        self.install_org_keys(
            org,
            OrgKeys {
                current,
                previous,
                object,
                generation,
            },
        )
    }

    /// Step 11: an org key wrapped under an older root version is wrapped again under the current
    /// one. Losing the compare-and-swap is fine: whoever won did the same, or rotated the key.
    fn rewrap_under_root(
        &self,
        org: OrgId,
        current: &OrgKey,
        object: &OrgKeyObject,
        generation: bma_keysvc::Generation,
    ) -> Result<Option<(Vec<u8>, bma_keysvc::Generation)>, Code> {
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
