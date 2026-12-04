//! The approval store every replica shares: a create-only object per nonce in the key store
//! (`approvals/<org>/<nonce>`, `bma-managed`). A proof spent on one replica is refused on every
//! other, because the first writer wins there and nowhere else. The executor consumes the nonce
//! after the gate and before the send, on the blocking pool, so a refused call dials nothing.
//!
//! Without a key service there is no store two replicas share, and [`NoSharedApprovals`] refuses
//! every request that carries an `approval` with `X_HELPER_UNSUPPORTED`: a per-replica store
//! would accept on replica B a proof already spent on replica A.

use std::sync::Arc;

use bma_exec::ApprovalStore;
use bma_managed::{ManagedVault, OnceKind};
use bma_types::{Code, OrgId};

/// No approval store is shared between replicas: every approval is refused.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoSharedApprovals;

impl ApprovalStore for NoSharedApprovals {
    fn consume(&self, _org: OrgId, _nonce: &str, _exp: u64) -> Result<(), Code> {
        Err(Code::HelperUnsupported)
    }
}

/// Spent approval nonces in the key store.
pub struct SharedApprovals {
    vault: Arc<ManagedVault>,
}

impl SharedApprovals {
    /// The store behind `vault`.
    #[must_use]
    pub fn new(vault: Arc<ManagedVault>) -> Self {
        Self { vault }
    }
}

impl ApprovalStore for SharedApprovals {
    /// `X_HELPER_APPROVAL_REFUSED` for a nonce spent before on any replica, a call already past
    /// its `exp`, or one whose `exp` is further away than a marker is kept (a day): its nonce
    /// could be swept and replayed before it expires. `X_SECRET_SOURCE_UNAVAILABLE` when the key
    /// store does not answer. Either way nothing is sent.
    fn consume(&self, org: OrgId, nonce: &str, exp: u64) -> Result<(), Code> {
        self.vault
            .consume_once(org, OnceKind::Approval, nonce, exp)
            .map_err(|code| match code {
                Code::SecretValueInvalid => Code::HelperApprovalRefused,
                other => other,
            })
    }
}
