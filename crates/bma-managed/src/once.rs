//! Single use across replicas: a create-only object per nonce. The first writer wins on any
//! replica; every later one is refused. This is the shared approval store of the sidecar's
//! replicas (an approval replayed on a second replica is refused there), the once-per-call-id
//! rule of `release`, and the once-per-statement rule of `regate`.

use bma_keysvc::Precondition;
use bma_types::{Code, OrgId};

use crate::ManagedVault;
use crate::limits::Limits;
use crate::names::{OnceKind, once_object};
use crate::store::Put;

impl ManagedVault {
    /// Consumes `nonce` for `org`, valid until `exp` (Unix seconds). The marker is kept at least
    /// until `exp` and `clock_margin_secs` more: the sweep deletes it by the `exp` it stores.
    ///
    /// # Errors
    ///
    /// The kind's refusal (`X_HELPER_APPROVAL_REFUSED` for an approval, `X_BROKER_REQUEST_REPLAYED`
    /// for a release) when the nonce was consumed before or `exp` has passed;
    /// `X_SECRET_VALUE_INVALID` for a nonce that is not one segment or an `exp` further away than
    /// `once_max_ttl_secs`; `X_SECRET_SOURCE_UNAVAILABLE` when the key store does not answer,
    /// and then nothing is released.
    pub fn consume_once(
        &self,
        org: OrgId,
        kind: OnceKind,
        nonce: &str,
        exp: u64,
    ) -> Result<(), Code> {
        let name = once_object(kind, org, nonce)?;
        let now = self.now();
        // The comparison the sweep uses, the margin later, to forget the marker (`Limits`).
        if Limits::nonce_expired(exp, now) {
            return Err(kind.refusal());
        }
        if exp > now.saturating_add(self.limits.once_max_ttl_secs) {
            return Err(Code::SecretValueInvalid);
        }
        match self
            .store
            .put(&name, exp.to_string().as_bytes(), Precondition::CreateOnly)?
        {
            Put::Done(_) => Ok(()),
            Put::Conflict => Err(kind.refusal()),
        }
    }
}
