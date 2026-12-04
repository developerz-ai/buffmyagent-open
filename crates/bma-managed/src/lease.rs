//! A lease over a key store object: one holder at a time across replicas, with an expiry so a
//! crashed holder does not hold it for ever. The OAuth refresh lease (`locks/<org>/<secret>`):
//! a rotating refresh token can be spent only once, so only one replica refreshes at a time.
//!
//! The object holds `<holder: 32 hex>.<until: Unix seconds>`. Taking it is a create-only write;
//! an expired lease is taken over by a compare-and-swap on the generation that was read, so two
//! replicas that both see it expired get one winner. Release deletes the object only at the
//! generation it read with this holder in it: a lease taken over between that read and the
//! delete is a newer generation, and survives. Nothing but the refresh order rests on the lease:
//! a token set is still stored by a compare-and-swap with one winner.

use bma_keysvc::Precondition;
use bma_types::{Code, OrgId};
use bma_vault::format::hex;

use crate::ManagedVault;
use crate::names::lock_object;
use crate::store::{Put, Store};

/// A held lease. Dropping it releases it (a blocking call: drop it on the blocking pool).
pub struct Lease {
    store: Store,
    object: String,
    holder: String,
    until: u64,
    released: bool,
}

/// When a lease object expires, or `None` for content this crate did not write.
pub(crate) fn lease_until(bytes: &[u8]) -> Option<u64> {
    parse(bytes).map(|(_, until)| until)
}

fn parse(bytes: &[u8]) -> Option<(&str, u64)> {
    let (holder, until) = std::str::from_utf8(bytes).ok()?.split_once('.')?;
    Some((holder, until.parse().ok()?))
}

impl Lease {
    /// When the lease expires, in Unix seconds. Past it another replica may take it.
    #[must_use]
    pub fn until(&self) -> u64 {
        self.until
    }

    /// Releases the lease now, and says whether the key store took the delete.
    ///
    /// # Errors
    ///
    /// `X_SECRET_SOURCE_UNAVAILABLE` when the key store does not answer: the lease then ends at
    /// its expiry.
    pub fn release(mut self) -> Result<(), Code> {
        self.give_up()
    }

    /// Leaves the lease to its expiry: nobody else takes it before then.
    pub(crate) fn keep(mut self) {
        self.released = true;
    }

    fn give_up(&mut self) -> Result<(), Code> {
        if std::mem::replace(&mut self.released, true) {
            return Ok(());
        }
        let held = self.store.get(&self.object)?;
        if let Some(object) = held
            && parse(&object.bytes).is_some_and(|(h, _)| h == self.holder)
        {
            // `false`: taken over since the read. The new holder's lease stays.
            self.store.delete_if(&self.object, object.generation)?;
        }
        Ok(())
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        // A failed release is not an error to anyone: the lease ends at its expiry.
        let _ = self.give_up();
    }
}

impl std::fmt::Debug for Lease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lease")
            .field("object", &self.object)
            .field("until", &self.until)
            .finish_non_exhaustive()
    }
}

impl ManagedVault {
    /// Takes the lease `locks/<org>/<name>` for `ttl_secs`, without waiting.
    ///
    /// # Errors
    ///
    /// `X_SECRET_LOCKED` while another holder has it and it has not expired (the caller waits
    /// and asks again, up to its own deadline); `X_SECRET_VALUE_INVALID` for a name that is not
    /// one segment; `X_SECRET_SOURCE_UNAVAILABLE` when the key store does not answer.
    pub fn acquire_lease(&self, org: OrgId, name: &str, ttl_secs: u64) -> Result<Lease, Code> {
        self.lease_at(lock_object(org, name)?, ttl_secs)
    }

    /// Takes the lease at `object`, as [`Self::acquire_lease`].
    pub(crate) fn lease_at(&self, object: String, ttl_secs: u64) -> Result<Lease, Code> {
        let now = self.now();
        let until = now.saturating_add(ttl_secs);
        let id: [u8; 16] = self.random(|random| {
            let mut id = [0; 16];
            random.fill(&mut id).map(|()| id)
        })?;
        let holder = hex(&id);
        let content = format!("{holder}.{until}");
        let precondition = match self.store.get(&object)? {
            None => Precondition::CreateOnly,
            // Expired, or not a lease this crate wrote: taken over, if nobody else got there.
            Some(held) if parse(&held.bytes).is_none_or(|(_, until)| until <= now) => {
                Precondition::Matches(held.generation)
            }
            Some(_) => return Err(Code::SecretLocked),
        };
        match self.store.put(&object, content.as_bytes(), precondition)? {
            Put::Done(_) => Ok(Lease {
                store: self.store.clone(),
                object,
                holder,
                until,
                released: false,
            }),
            Put::Conflict => Err(Code::SecretLocked),
        }
    }
}
