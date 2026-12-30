//! What a resolution takes and gives: the request's part ([`ResolveInput`]), the vendor seam
//! ([`Source`]) and the result ([`Resolved`]).

use std::fmt;
use std::time::Instant;

use bma_broker::inject_plan::Fields;
use bma_broker::{Binding, InjectRule, Injection, SecretBytes};
use bma_types::{Code, ConnectionId, ItemId, OrgId};
use bma_vault::managed::SignedGates;

use crate::keyring::SealedItem;
use crate::reference::Reference;

/// A vendor's secret manager (slice 104/08): reads one value with the adapter token.
pub trait Source {
    /// Every host and port this source sends the adapter token to. `fetch` dials nothing else.
    /// The adapter item's sealed binding must admit each of them, or the token is not handed
    /// over; a source that names none gets nothing.
    fn endpoints(&self) -> Vec<(String, u16)>;

    /// The value at `path` (the reference's path, from the sealed item).
    ///
    /// # Errors
    ///
    /// `X_SECRET_NOT_FOUND`, or `X_SECRET_SOURCE_UNAVAILABLE` for anything that may pass: the
    /// only refusal a fallback is tried on.
    fn fetch(
        &self,
        path: &str,
        token: &SecretBytes,
        deadline: Instant,
    ) -> Result<SecretBytes, Code>;
}

/// A reference with the item that backs it. The connection row's own reference text is display
/// metadata; the sealed item is what counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretRef {
    /// The parsed reference.
    pub reference: Reference,
    /// The sealed item behind it.
    pub item: ItemId,
}

/// The control fields of `ExecRequest.connection.secret`, checked again here because the
/// executor is the last line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SecretControl {
    /// Revoked by a person.
    pub revoked: bool,
    /// Unix seconds, when the secret expires.
    pub expires_at: Option<u64>,
}

/// What one call resolves.
pub struct ResolveInput<'a> {
    /// The org of the call. Every item must belong to it.
    pub org: OrgId,
    /// The connection, for the caller's logs.
    pub connection_id: ConnectionId,
    /// The connection's reference.
    pub reference: &'a SecretRef,
    /// Tried in order, only when the one before answered `X_SECRET_SOURCE_UNAVAILABLE`.
    pub fallback: &'a [SecretRef],
    /// Revoked and expiry.
    pub control: SecretControl,
    /// The hosts the connection row names, if any. Compared with the sealed binding.
    pub row_hosts: &'a [String],
    /// Every sealed item the request carries, one version of each.
    pub items: &'a [SealedItem],
    /// The version the app holds as current for each item it names: the connection's, its
    /// fallbacks' and the adapters'. An item with no entry, two entries, or another sealed version
    /// is refused, so a version from before a rotation is not replayed. (Rollback against the app itself needs the helper's own
    /// record of the highest version seen, slice 105.)
    pub current: &'a [(ItemId, u64)],
    /// When a vendor source must have answered. Native only: the browser build has no vendor
    /// source and no monotonic clock it may read.
    #[cfg(not(target_arch = "wasm32"))]
    pub deadline: Instant,
}

/// A sealed credential form, opened for one call (slice 104/27). `Debug` prints names only.
#[derive(Debug)]
pub struct ResolvedForm {
    /// The sealed values. The executor adds the connection row's plain values, each under a
    /// name of [`Self::plain_names`] only.
    pub fields: Fields,
    /// Where each field goes, as sealed.
    pub rules: Vec<InjectRule>,
    /// The form fields a plain value may be handed in for: listed in the form and not sealed.
    pub plain_names: Vec<String>,
    /// The sealed fields that hold the id of a key, as the person who typed them read
    /// (`FormField::is_key_id`): the only sealed values a presigned link may show.
    pub key_ids: Vec<String>,
}

/// A resolved secret. `Debug` leaves out the value.
pub struct Resolved {
    /// The value, for the injector only. Empty for a sealed form, whose values are in
    /// [`Self::form`] and whose `inject` is [`Injection::Rules`].
    pub secret: SecretBytes,
    /// The sealed binding, as the broker enforces it: the only binding the executors enforce.
    pub binding: Binding,
    /// The sealed database, for a SQL connection (one host, one port).
    pub database: Option<String>,
    /// The sealed injection, checked by the broker.
    pub inject: Injection,
    /// The sealed tags.
    pub tags: Vec<String>,
    /// The sealed binding's host patterns, as the vault wrote them: for a caller that must
    /// know the exact set, not only what [`Resolved::binding`] admits.
    pub hosts: Vec<String>,
    /// The sealed binding's ports. Empty: 443.
    pub ports: Vec<u16>,
    /// The item that answered.
    pub item_id: ItemId,
    /// Its version.
    pub version: u64,
    /// The gates sealed with a managed secret (104/25 step 14): the executor refuses a matching
    /// call without a proof signed by one of these keys, whatever consent the app sends. `None`
    /// for a private item and for a managed one without them.
    pub signed_gates: Option<SignedGates>,
    /// SHA-256 of each browser extension key a managed value may be released to. Empty: off.
    pub extension_keys_sha256: Vec<String>,
    /// Which reference answered: 0 the connection's, 1 and up its fallbacks in order.
    pub answered_by: usize,
    /// The sealed form, when the item holds fields and rules instead of one value.
    pub form: Option<ResolvedForm>,
    /// For a password manager's reference: the item, and its version, whose token fetched it.
    pub adapter: Option<(ItemId, u64)>,
    /// For the access token of an upstream sign-in: what names it to a person. `item_id` is then
    /// the connector's binding item and `version` the token set's own.
    pub sign_in: Option<SignIn>,
}

/// An upstream sign-in whose access token was resolved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignIn {
    /// The token set's name, `oauth-<40 hex>`: a refresh keeps it, another sign-in has another.
    pub token_set: String,
    /// The version of the connector's binding item.
    pub binding_version: u64,
}

impl fmt::Debug for Resolved {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Resolved")
            .field("secret", &"[redacted]")
            .field("binding", &self.binding)
            .field("inject", &self.inject)
            .field("form", &self.form)
            .field("item_id", &self.item_id)
            .field("version", &self.version)
            .field("signed_gates", &self.signed_gates)
            .field("answered_by", &self.answered_by)
            .finish_non_exhaustive()
    }
}
