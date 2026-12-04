//! Destroying (104/25 step 10). The pointer is swapped to `destroyed` first, so from that write
//! no replica opens the secret; the key objects are deleted after. The destroyed pointer stays
//! as a tombstone: `activate` refuses it for good, so no stale replica and no replayed candidate
//! can bring the secret back. Every step can be repeated.

use bma_keysvc::Precondition;
use bma_types::{Code, ItemId, OrgId};
use bma_vault::managed::names::{active_object, data_key_prefix, org_key_object};
use bma_vault::managed::{DkId, Pointer, PointerState};

use crate::ManagedVault;
use crate::metrics::bump;
use crate::names::token_envelope_prefix;
use crate::store::Put;

/// How often a swap is tried again when another writer moved the pointer in between.
const SWAP_ATTEMPTS: usize = 8;

impl ManagedVault {
    /// Destroys a secret (`POST /v1/vault/destroy`). Answers whether it had an active version.
    /// Idempotent: on a destroyed secret it repeats the deletes.
    ///
    /// # Errors
    ///
    /// `X_SECRET_SOURCE_UNAVAILABLE` when the key store does not answer, or the pointer kept
    /// moving under 8 attempts. Call again.
    pub fn destroy(&self, org: OrgId, secret: ItemId) -> Result<bool, Code> {
        let was_active = self.tombstone(org, secret)?;
        self.store
            .delete_under(&data_key_prefix(org, secret), |_| false)?;
        self.store
            .delete_under(&token_envelope_prefix(org, secret), |_| false)?;
        self.evict(org, &[secret])?;
        if was_active {
            bump(&self.metrics.destroys);
        }
        Ok(was_active)
    }

    fn tombstone(&self, org: OrgId, secret: ItemId) -> Result<bool, Code> {
        let name = active_object(org, secret);
        for _ in 0..SWAP_ATTEMPTS {
            let (pointer, precondition, was_active) = match self.read_pointer(org, secret)? {
                Some((pointer, _)) if pointer.state == PointerState::Destroyed => return Ok(false),
                Some((pointer, generation)) => {
                    let was_active = pointer != Pointer::NOTHING;
                    (pointer, Precondition::Matches(generation), was_active)
                }
                // Never activated: candidates may still exist, and none may ever activate.
                None => (
                    Pointer {
                        version: 1,
                        dk_id: DkId([0; 16]),
                        aad_sha256: [0; 32],
                        state: PointerState::Destroyed,
                    },
                    Precondition::CreateOnly,
                    false,
                ),
            };
            // A tombstone names a version from 1: over "nothing active" it is the never-activated one.
            let destroyed = Pointer {
                state: PointerState::Destroyed,
                version: pointer.version.max(1),
                ..pointer
            };
            if let Put::Done(_) = self
                .store
                .put(&name, &destroyed.to_bytes()?, precondition)?
            {
                return Ok(was_active);
            }
        }
        Err(Code::SecretSourceUnavailable)
    }

    /// Org deletion: destroys every secret of the org, then deletes `orgkeys/<org>`, which makes
    /// every backup of the org's envelopes unreadable. Answers how many secrets had an active
    /// version. Idempotent.
    ///
    /// # Errors
    ///
    /// As [`Self::destroy`].
    pub fn destroy_org(&self, org: OrgId) -> Result<u64, Code> {
        let prefix = format!("active/{org}/");
        let mut destroyed = 0;
        for listed in self.store.list(&prefix)? {
            let secret = listed
                .name
                .as_str()
                .strip_prefix(&prefix)
                .and_then(|id| id.parse::<ItemId>().ok());
            if let Some(secret) = secret {
                destroyed += u64::from(self.destroy(org, secret)?);
            }
        }
        // Candidates of secrets that never had a pointer, and stored token envelopes.
        self.store.delete_under(&format!("dk/{org}/"), |_| false)?;
        self.store
            .delete_under(&format!("oauth/{org}/"), |_| false)?;
        self.store.delete(&org_key_object(org))?;
        self.evict_org(org)?;
        Ok(destroyed)
    }
}
