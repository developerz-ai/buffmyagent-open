//! The key store objects this crate adds to `bma_vault::managed::names`. Every name carries ids
//! only, and every free segment is checked to stay one segment.
//!
//! | Object | Holds | Written by |
//! |---|---|---|
//! | `entrycert/<key id>` | The signed certificate of the entry key `entry/<key id>`, as JSON | 112's ceremony, [`crate::provision_entry_key`] |
//! | `approvals/<org>/<nonce>` | Created once per approval nonce; content: its expiry | [`crate::ManagedVault::consume_once`] |
//! | `released/<org>/<call id>` | Created once per released call id; content: its expiry | [`crate::ManagedVault::release`] |
//! | `requests/<org>/<link id>` | Created once per setup link an entry was sealed for; content as a consumed entry's | [`crate::ManagedVault::seal`] |
//! | `gatechanges/<org>/<nonce>` | Created once per gate change statement; content: its expiry | [`crate::ManagedVault::regate`] |
//! | `locks/<org>/rotate` | The lease of an org key rotation, kept for the least time between two | [`crate::ManagedVault::rotate_org`] |
//! | `locks/<org>/<name>` | A lease: holder and expiry | [`crate::ManagedVault::acquire_lease`] |
//! | `locks/sweep` | The lease of the replica whose turn it is to sweep | [`crate::ManagedVault::sweep_in_turn`] |
//! | `oauth/<org>/<secret>/<version>/<dk id>` | The envelope (ciphertext) of one sealed token set | [`crate::ManagedVault::put_tokens`] |
//! | `abandoned/<org>/<secret>/<version>/<dk id>` | Created once: this candidate never activates | [`crate::ManagedVault::abandon`] |

use bma_types::{Code, ItemId, OrgId};
use bma_vault::managed::names::segment;
use bma_vault::managed::{DkId, ManagedAddress};

/// What a single-use marker is for. Each kind has its own prefix and its own refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnceKind {
    /// An approval nonce: a second use is `X_HELPER_APPROVAL_REFUSED`.
    Approval,
    /// A released call id: a second release is `X_BROKER_REQUEST_REPLAYED`.
    Release,
    /// The nonce of a gate change statement: a second regate with it is
    /// `X_BROKER_REQUEST_REPLAYED`.
    GateChange,
}

impl OnceKind {
    pub(crate) const ALL: [Self; 3] = [Self::Approval, Self::Release, Self::GateChange];

    pub(crate) const fn prefix(self) -> &'static str {
        match self {
            Self::Approval => "approvals",
            Self::Release => "released",
            Self::GateChange => "gatechanges",
        }
    }

    pub(crate) const fn refusal(self) -> Code {
        match self {
            Self::Approval => Code::HelperApprovalRefused,
            Self::Release | Self::GateChange => Code::BrokerRequestReplayed,
        }
    }
}

/// `locks/sweep`: the timer sweep's lease. Two segments, so it is no org's lock.
pub const SWEEP_LOCK: &str = "locks/sweep";

/// The lease name of an org key rotation, `locks/<org>/rotate`. A refresh lease is named
/// `oauth-…` (the sidecar's `lease.rs`), so the two never meet.
pub const ROTATE_LOCK: &str = "rotate";

/// Whether `secret` is in the id space of OAuth custody: a version 8 UUID, which
/// [`crate::TokenSlot::from_digest`] makes and nothing else here does. The app's own secret ids
/// are of another version, so a vault route can tell a custody slot from a secret the app may
/// seal, activate, abandon, destroy, regate or release, and refuse it
/// (`X_SECRET_REFERENCE_INVALID`): only the sidecar's own token store writes a slot.
#[must_use]
pub fn is_custody_id(secret: ItemId) -> bool {
    (secret.as_u128() >> 76) & 0xf == 8
}

/// Refuses a custody slot on a route the app calls.
pub(crate) fn not_custody(secret: ItemId) -> Result<(), Code> {
    if is_custody_id(secret) {
        return Err(Code::SecretReferenceInvalid);
    }
    Ok(())
}

/// `entrycert/<key id>`.
///
/// # Errors
///
/// `X_SECRET_VALUE_INVALID` for a key id that is not one segment.
pub fn entry_certificate_object(key_id: &str) -> Result<String, Code> {
    Ok(format!("entrycert/{}", segment(key_id)?))
}

/// `approvals/<org>/<nonce>` or `released/<org>/<call id>`.
///
/// # Errors
///
/// `X_SECRET_VALUE_INVALID` for a nonce that is not one segment.
pub fn once_object(kind: OnceKind, org: OrgId, nonce: &str) -> Result<String, Code> {
    Ok(format!("{}/{org}/{}", kind.prefix(), segment(nonce)?))
}

/// `locks/<org>/<name>`: `TokenKey::lease_path` of `bma-exec`.
///
/// # Errors
///
/// `X_SECRET_VALUE_INVALID` for a name that is not one segment.
pub fn lock_object(org: OrgId, name: &str) -> Result<String, Code> {
    Ok(format!("locks/{org}/{}", segment(name)?))
}

/// `oauth/<org>/<secret>/`: every stored envelope of one token set.
#[must_use]
pub fn token_envelope_prefix(org: OrgId, secret: ItemId) -> String {
    format!("oauth/{org}/{secret}/")
}

/// `oauth/<org>/<secret>/<version>/<dk id hex>`.
#[must_use]
pub fn token_envelope_object(address: &ManagedAddress, dk_id: &DkId) -> String {
    format!(
        "{}{}/{}",
        token_envelope_prefix(address.org, address.secret),
        address.version,
        dk_id.to_hex()
    )
}

/// `abandoned/<org>/<secret>/<version>/<dk id hex>`.
#[must_use]
pub fn abandoned_object(address: &ManagedAddress, dk_id: &DkId) -> String {
    format!(
        "abandoned/{}/{}/{}/{}",
        address.org,
        address.secret,
        address.version,
        dk_id.to_hex()
    )
}

/// The version in an `oauth/…` or `dk/…` object name: its fourth segment.
pub(crate) fn version_of(object: &str) -> Option<u64> {
    object.split('/').nth(3)?.parse().ok()
}
