//! What the canonical request says of the secrets a call uses (104/02): item, version and role of
//! each, so an approval releases the call through the secrets it was given for. One function per
//! role, for every kind and every executor: the native one, the WebAssembly core, the helper's
//! local servers.

use std::collections::BTreeSet;

use bma_broker::Refusal;
use bma_canon::{ItemVersion, SecretRole, SecretUse};
use bma_resolve::Resolved;

use crate::form;

/// `resolved` used as `role`. For an upstream sign-in the item is the connector's binding item at
/// its version, with the token set's name; for a password manager's reference, the item and the
/// one whose token fetched it.
#[must_use]
pub fn named(role: SecretRole, resolved: &Resolved) -> SecretUse {
    let version = match &resolved.sign_in {
        Some(sign_in) => sign_in.binding_version,
        None => resolved.version,
    };
    let sign_in = resolved.sign_in.as_ref();
    SecretUse {
        adapter: resolved.adapter.map(|(item, version)| ItemVersion {
            item: item.to_string(),
            version,
        }),
        token_set: sign_in.map(|sign_in| sign_in.token_set.clone()),
        ..SecretUse::new(role, resolved.item_id.to_string(), version)
    }
}

/// The connection's own secret. Through a sealed form, with every plain field the call uses by
/// name and value ([`form::used_fields`]): `filled` are the placeholders replaced in it.
///
/// # Errors
///
/// `X_SECRET_FORMAT_UNSUPPORTED` for a rule whose template does not parse.
pub fn connection(resolved: &Resolved, filled: BTreeSet<String>) -> Result<SecretUse, Refusal> {
    let form = resolved.form.as_ref();
    let fields = form
        .map(|form| form::used_fields(form, filled))
        .transpose()?;
    Ok(SecretUse {
        fields,
        ..named(SecretRole::Connection, resolved)
    })
}
