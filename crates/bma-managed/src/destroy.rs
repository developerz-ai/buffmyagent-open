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
use crate::names::{OnceKind, token_envelope_prefix};
use crate::store::Put;

/// How often a swap is tried again when another writer moved the pointer in between.
const SWAP_ATTEMPTS: usize = 8;

/// Secrets per page of an org deletion: what is done again when a call stops inside one.
const ORG_PAGE: usize = 100;

/// What one call of [`ManagedVault::destroy_org`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OrgDestroyed {
    /// Secrets this call destroyed that had an active version.
    pub destroyed: u64,
    /// Secrets this call went through, destroyed before or not.
    pub secrets: u64,
    /// `None`: the org is gone, every secret and its key. Else the call stopped early: call
    /// again with this as `after`.
    pub next: Option<String>,
}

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

    /// Org deletion: tombstones every secret of the org, then deletes what else the org has in
    /// the key store (data keys, token envelopes, leases, approval, release and abandon markers)
    /// and last `orgkeys/<org>`, which makes every backup of the org's envelopes unreadable.
    /// Idempotent.
    ///
    /// The secrets are gone through a page at a time, from `after` (`None`: the start). `go_on`
    /// is asked before each page: when it answers `false` the call stops with
    /// [`OrgDestroyed::next`] set and the org's key still in place, and the caller calls again
    /// with that `after`. A caller with no deadline passes `&|| true`.
    ///
    /// `consumed/<org>/…` markers are left to their own timer on purpose: without them an entry
    /// captured before the deletion could be sealed again for a secret that never had a pointer.
    ///
    /// # Errors
    ///
    /// As [`Self::destroy`]. What was tombstoned stays so: call again from the same `after`.
    pub fn destroy_org(
        &self,
        org: OrgId,
        after: Option<&str>,
        go_on: &dyn Fn() -> bool,
    ) -> Result<OrgDestroyed, Code> {
        let prefix = format!("active/{org}/");
        let mut done = OrgDestroyed::default();
        let mut token = after.map(str::to_owned);
        loop {
            if !go_on() {
                // An empty token cannot be told from "the start": the first page is cheap again.
                done.next = Some(token.unwrap_or_default());
                return Ok(done);
            }
            let from = token.as_deref().filter(|token| !token.is_empty());
            let page = self.store.list_page(&prefix, from, ORG_PAGE)?;
            for listed in &page.items {
                let secret = listed.name.as_str().strip_prefix(&prefix);
                if let Some(secret) = secret.and_then(|id| id.parse::<ItemId>().ok()) {
                    let was_active = self.tombstone(org, secret)?;
                    done.destroyed += u64::from(was_active);
                    done.secrets += 1;
                    if was_active {
                        bump(&self.metrics.destroys);
                    }
                }
            }
            match page.next {
                Some(next) => token = Some(next),
                None => break,
            }
        }
        // Every pointer of the org is a tombstone now: its keys, its token envelopes, and what
        // only this org's calls could read again, go in one pass each.
        for prefix in ["dk", "oauth", "locks", "abandoned"] {
            self.store
                .delete_under(&format!("{prefix}/{org}/"), |_| false)?;
        }
        for kind in OnceKind::ALL {
            self.store
                .delete_under(&format!("{}/{org}/", kind.prefix()), |_| false)?;
        }
        self.store.delete(&org_key_object(org))?;
        self.evict_org(org)?;
        Ok(done)
    }
}
