//! Destroying (104/25 step 10). The pointer is swapped to `destroyed` first, so from that write
//! no replica opens the secret; the key objects are deleted after. The destroyed pointer stays
//! as a tombstone: `activate` refuses it for good, so no stale replica and no replayed candidate
//! can bring the secret back. Every step can be repeated.
//!
//! # An org
//!
//! [`ManagedVault::destroy_org`] has two phases, and the second never starts on a caller's word:
//!
//! 1. Tombstone. Every pointer under `active/<org>/` is made `destroyed`, a page at a time. The
//!    cursor a call hands back (`OrgDestroyed::next`) only says where this phase goes on. It
//!    is the caller's string when it comes back, so nothing is concluded from it.
//! 2. Delete. The org's data keys, token envelopes, markers and last `orgkeys/<org>` go only in
//!    a call that itself walked `active/<org>/` from the first page to the last and found every
//!    pointer destroyed already. A pass that had to tombstone one (a secret activated behind an
//!    earlier pass, a cursor that skipped ahead) is followed by another pass from the start. So
//!    no call deletes the org's key while a pointer of the org still says `active`.
//!
//! The walk from the start is cheap on a replica that did the tombstoning: it remembers each
//! pointer it destroyed (the sweep's memory, by generation), and `destroyed` is final, so a
//! remembered one is not read again. Each phase has its own budget ([`OrgBudget`]).

use bma_keysvc::Precondition;
use bma_types::{Code, ItemId, OrgId};
use bma_vault::managed::names::{active_object, data_key_prefix, org_key_object};
use bma_vault::managed::{DkId, Pointer, PointerState};

use crate::metrics::bump;
use crate::names::{OnceKind, not_custody, token_envelope_prefix};
use crate::store::Put;
use crate::{ManagedVault, locked};

/// How often a swap is tried again when another writer moved the pointer in between.
const SWAP_ATTEMPTS: usize = 8;

/// Secrets per page of an org deletion: what is done again when a call stops inside one.
const ORG_PAGE: usize = 100;

/// How long each phase of [`ManagedVault::destroy_org`] may go on. Each is asked before every
/// unit of work (a page of pointers, one delete); a caller with no deadline passes `&|| true`.
#[derive(Clone, Copy)]
pub struct OrgBudget<'a> {
    /// The tombstone phase.
    pub tombstone: &'a dyn Fn() -> bool,
    /// The delete phase. Its own clock: it starts only when the tombstone phase is through.
    pub delete: &'a dyn Fn() -> bool,
}

impl<'a> OrgBudget<'a> {
    /// One answer for both phases.
    #[must_use]
    pub fn same(go_on: &'a dyn Fn() -> bool) -> Self {
        Self {
            tombstone: go_on,
            delete: go_on,
        }
    }
}

/// What one call of [`ManagedVault::destroy_org`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OrgDestroyed {
    /// Secrets this call destroyed that had an active version.
    pub destroyed: u64,
    /// Pointers this call read, destroyed before or not. One this replica already knows to be
    /// destroyed is not read again, and not counted again.
    pub secrets: u64,
    /// `None`: the org is gone, every secret and its key. Else the call stopped early: call
    /// again with this as `after`.
    pub next: Option<String>,
}

/// What became of one pointer.
struct Tombstoned {
    /// It had an active version until this call.
    was_active: bool,
    /// It was destroyed before this call looked.
    already: bool,
}

impl ManagedVault {
    /// Destroys a secret (`POST /v1/vault/destroy`). Answers whether it had an active version.
    /// Idempotent: on a destroyed secret it repeats the deletes.
    ///
    /// # Errors
    ///
    /// `X_SECRET_SOURCE_UNAVAILABLE` when the key store does not answer, or the pointer kept
    /// moving under 8 attempts. Call again. `X_SECRET_REFERENCE_INVALID` for an id of OAuth
    /// custody: a token set is forgotten through the executor, never destroyed by the app.
    pub fn destroy(&self, org: OrgId, secret: ItemId) -> Result<bool, Code> {
        self.destroy_while(org, secret, &|| true)
            .map(|(was_active, _)| was_active)
    }

    /// [`Self::destroy`] inside a budget, asked before each key object is deleted. Answers
    /// whether the secret had an active version, and whether every delete was done: on `false`
    /// the secret is destroyed (nothing opens it) and the same call again deletes the rest.
    ///
    /// # Errors
    ///
    /// As [`Self::destroy`].
    pub fn destroy_while(
        &self,
        org: OrgId,
        secret: ItemId,
        go_on: &dyn Fn() -> bool,
    ) -> Result<(bool, bool), Code> {
        not_custody(secret)?;
        self.destroy_any(org, secret, go_on)
    }

    /// [`Self::destroy_while`] for any secret: the app's, and a token set of OAuth custody.
    pub(crate) fn destroy_any(
        &self,
        org: OrgId,
        secret: ItemId,
        go_on: &dyn Fn() -> bool,
    ) -> Result<(bool, bool), Code> {
        let was_active = self.tombstone(org, secret)?.was_active;
        if was_active {
            bump(&self.metrics.destroys);
        }
        self.evict(org, &[secret])?;
        let done = self
            .store
            .delete_all_while(&data_key_prefix(org, secret), go_on)?
            && self
                .store
                .delete_all_while(&token_envelope_prefix(org, secret), go_on)?;
        Ok((was_active, done))
    }

    fn tombstone(&self, org: OrgId, secret: ItemId) -> Result<Tombstoned, Code> {
        let name = active_object(org, secret);
        for _ in 0..SWAP_ATTEMPTS {
            let (pointer, precondition, was_active) = match self.read_pointer(org, secret)? {
                Some((pointer, generation)) if pointer.state == PointerState::Destroyed => {
                    self.remember_destroyed(org, secret, generation, pointer)?;
                    return Ok(Tombstoned {
                        was_active: false,
                        already: true,
                    });
                }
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
            if let Put::Done(generation) =
                self.store
                    .put(&name, &destroyed.to_bytes()?, precondition)?
            {
                self.remember_destroyed(org, secret, generation, destroyed)?;
                return Ok(Tombstoned {
                    was_active,
                    already: false,
                });
            }
        }
        Err(Code::SecretSourceUnavailable)
    }

    /// Keeps a destroyed pointer in the sweep's memory: nothing writes over a destroyed pointer,
    /// so the next walk over this org does not read it again.
    fn remember_destroyed(
        &self,
        org: OrgId,
        secret: ItemId,
        generation: bma_keysvc::Generation,
        pointer: Pointer,
    ) -> Result<(), Code> {
        locked(&self.sweep_pointers)?.insert((org, secret), (generation, pointer));
        Ok(())
    }

    fn known_destroyed(&self, org: OrgId, secret: ItemId) -> Result<bool, Code> {
        Ok(locked(&self.sweep_pointers)?
            .get(&(org, secret))
            .is_some_and(|(_, pointer)| pointer.state == PointerState::Destroyed))
    }

    /// Org deletion: tombstones every secret of the org, then deletes what else the org has in
    /// the key store (data keys, token envelopes, leases, approval, release, gate change and
    /// abandon markers) and last `orgkeys/<org>`, which makes every backup of the org's
    /// envelopes unreadable. Idempotent. The two phases and what `after` may and may not do are
    /// in the module comment.
    ///
    /// `after` is the `next` of the call before (`None`: the start). When a budget runs out the
    /// call stops with [`OrgDestroyed::next`] set and the org's key still in place, and the
    /// caller calls again with that `after`.
    ///
    /// `consumed/<org>/…` markers are left to their own timer on purpose: without them an entry
    /// captured before the deletion could be sealed again for a secret that never had a pointer.
    /// So are `requests/<org>/…` markers, by the same rule: the sweep deletes both.
    ///
    /// # Errors
    ///
    /// As [`Self::destroy`]. What was tombstoned stays so: call again from the same `after`.
    pub fn destroy_org(
        &self,
        org: OrgId,
        after: Option<&str>,
        budget: OrgBudget<'_>,
    ) -> Result<OrgDestroyed, Code> {
        let prefix = format!("active/{org}/");
        let mut done = OrgDestroyed::default();
        let mut token = after.filter(|token| !token.is_empty()).map(str::to_owned);
        // Whether the pass under way began at the first page, in this call, and has met only
        // pointers destroyed before it looked.
        let mut clean = token.is_none();
        loop {
            if !(budget.tombstone)() {
                // An empty token is "the start": the first page is cheap again.
                done.next = Some(token.unwrap_or_default());
                return Ok(done);
            }
            let page = self.store.list_page(&prefix, token.as_deref(), ORG_PAGE)?;
            for listed in &page.items {
                let secret = listed.name.as_str().strip_prefix(&prefix);
                let Some(secret) = secret.and_then(|id| id.parse::<ItemId>().ok()) else {
                    continue;
                };
                if self.known_destroyed(org, secret)? {
                    continue;
                }
                let tombstoned = self.tombstone(org, secret)?;
                clean &= tombstoned.already;
                done.secrets += 1;
                done.destroyed += u64::from(tombstoned.was_active);
                if tombstoned.was_active {
                    bump(&self.metrics.destroys);
                }
            }
            token = page.next;
            if token.is_some() {
                continue;
            }
            if clean {
                break;
            }
            // The listing ended, but this pass did not start at the first page in this call,
            // or it found a pointer still alive: nothing is known about the pages before.
            clean = true;
        }
        // Every pointer of the org was a tombstone on one walk from the start: its keys, its
        // token envelopes, and what only this org's calls could read again, go now.
        let prefixes = ["dk", "oauth", "locks", "abandoned"]
            .into_iter()
            .chain(OnceKind::ALL.iter().map(|kind| kind.prefix()));
        for kind in prefixes {
            let all = self
                .store
                .delete_all_while(&format!("{kind}/{org}/"), budget.delete)?;
            if !all {
                done.next = Some(String::new());
                return Ok(done);
            }
        }
        self.store.delete(&org_key_object(org))?;
        self.evict_org(org)?;
        Ok(done)
    }
}
