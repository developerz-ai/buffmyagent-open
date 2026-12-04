//! Abandoning a candidate (the fence of a crashed seal): after it, no `activate` that names the
//! candidate can ever succeed, on any replica, so the app may discard the row it kept for it.
//!
//! The pointer's compare-and-swap is the one arbiter between `abandon` and a concurrent
//! `activate`. Deleting the candidate after reading the pointer would not be enough: an
//! activation could swap between the read and the delete and leave a pointer that names a
//! deleted key. So:
//!
//! 1. `abandon` reads the pointer (generation `g`). If it names this candidate, the answer is
//!    [`Abandoned::Active`] and nothing changes.
//! 2. It writes the tombstone `abandoned/<org>/<secret>/<version>/<dk id>`, create-only.
//! 3. It moves the pointer's generation with a compare-and-swap on `g` that writes the same
//!    bytes. A secret with no pointer gets [`Pointer::NOTHING`], create-only. If the swap loses,
//!    it starts again from the read.
//! 4. Only then it deletes the candidate's key object.
//!
//! `activate` reads the pointer, then checks the tombstone, then swaps on the generation it
//! read. An activation that read the pointer before step 3 loses its swap, reads again and sees
//! the tombstone. One that reads after step 3 sees the tombstone, written in step 2. An
//! activation that swapped before step 3 makes step 3 lose: `abandon` reads again, finds the
//! pointer naming the candidate, removes its tombstone and answers `Active`. In no order does a
//! pointer name a key this call deleted.

use bma_keysvc::Precondition;
use bma_types::Code;
use bma_vault::managed::names::{active_object, data_key_object, data_key_prefix};
use bma_vault::managed::{DkId, ManagedAddress, Pointer, PointerState};

use crate::ManagedVault;
use crate::names::{abandoned_object, version_of};
use crate::store::Put;

/// How often the generation move is tried again when another writer moved the pointer first.
const ATTEMPTS: usize = 8;

/// What `abandon` found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Abandoned {
    /// The pointer already names this candidate at this version: it is the active one, and the
    /// app adopts its row.
    Active,
    /// The candidate is retired for good: an `activate` naming it is refused from now on.
    Abandoned,
}

impl ManagedVault {
    /// Abandons the candidate `dk_id` of `address.version` (`POST /v1/vault/abandon`). The same
    /// call again answers the same, also when the key object is already gone. A candidate that
    /// was never sealed, or was swept, answers [`Abandoned::Abandoned`] and is fenced all the
    /// same: a seal still on its way cannot activate it later.
    ///
    /// # Errors
    ///
    /// `X_SECRET_VERSION_CONFLICT`, and nothing changed, when `dk_id` is not a candidate of that
    /// version: its key object exists under another version of the secret, or the pointer
    /// names it at another version. `X_SECRET_SOURCE_UNAVAILABLE` when the key store does not
    /// answer or the pointer kept moving: call again. `X_SECRET_REFERENCE_INVALID` for an id of
    /// OAuth custody.
    pub fn abandon(&self, address: &ManagedAddress, dk_id: &DkId) -> Result<Abandoned, Code> {
        crate::names::not_custody(address.secret)?;
        let candidate = data_key_object(address, dk_id)?;
        let suffix = format!("/{}", dk_id.to_hex());
        let mut elsewhere = false;
        self.store
            .each(&data_key_prefix(address.org, address.secret), |listed| {
                let name = listed.name.as_str();
                elsewhere |= name.ends_with(&suffix) && version_of(name) != Some(address.version);
                Ok(())
            })?;
        if elsewhere {
            return Err(Code::SecretVersionConflict);
        }
        let name = active_object(address.org, address.secret);
        let tombstone = abandoned_object(address, dk_id);
        for _ in 0..ATTEMPTS {
            let (bytes, precondition) = match self.read_pointer(address.org, address.secret)? {
                Some((pointer, _)) if pointer.dk_id == *dk_id && pointer != Pointer::NOTHING => {
                    if pointer.version != address.version {
                        return Err(Code::SecretVersionConflict);
                    }
                    // An activation won: a tombstone this call wrote on an earlier turn goes.
                    self.store.delete(&tombstone)?;
                    return Ok(match pointer.state {
                        PointerState::Active => Abandoned::Active,
                        PointerState::Destroyed => Abandoned::Abandoned,
                    });
                }
                // Destroyed, or already at or past this version: nothing of this version can
                // activate any more, so there is nothing to fence.
                Some((pointer, _))
                    if pointer.state == PointerState::Destroyed
                        || pointer.version >= address.version =>
                {
                    self.store.delete(&candidate)?;
                    return Ok(Abandoned::Abandoned);
                }
                Some((pointer, generation)) => {
                    (pointer.to_bytes()?, Precondition::Matches(generation))
                }
                None => (Pointer::NOTHING.to_bytes()?, Precondition::CreateOnly),
            };
            // Create-only: already there on a repeat, which is as good.
            self.store
                .put(&tombstone, b"abandoned", Precondition::CreateOnly)?;
            if let Put::Done(_) = self.store.put(&name, &bytes, precondition)? {
                self.store.delete(&candidate)?;
                self.evict(address.org, &[address.secret])?;
                return Ok(Abandoned::Abandoned);
            }
        }
        Err(Code::SecretSourceUnavailable)
    }
}
