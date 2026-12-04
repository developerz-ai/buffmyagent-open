//! Raising a field to secret later (plan 104 slice 25, step 18): a pure function from the active
//! plaintext and an entry that holds only the raised field to the plaintext of the next version.
//!
//! The person typed one value, so nothing else may move. The entry states the hosts, the rules,
//! the tags, the gates and the extension keys it believes the secret has, and each must equal
//! what was sealed, exactly. The sealed fields of the old version are kept, the raised one is
//! added, and the result is sealed as version `n + 1` under a new data key.

use bma_types::Code;

use super::plain::{ManagedContent, ManagedPlain};

/// The next version's plaintext: `old` with the fields of `entry` added. `entered_by`,
/// `entered_at`, the entry nonce and the request are the entry's.
///
/// # Errors
///
/// `X_SECRET_BINDING_MISMATCH` when the entry changes a host, a port, the database, a rule, a
/// tag, the signed gates or the extension keys; `X_SECRET_VALUE_INVALID` when either side is a
/// single value, when the entry names a field that is sealed already, or when the result breaks
/// a rule of [`super::fields::check`].
pub fn carry(old: ManagedPlain, entry: ManagedPlain) -> Result<ManagedPlain, Code> {
    let (ManagedContent::Fields(kept), ManagedContent::Fields(raised)) =
        (old.content, entry.content)
    else {
        return Err(Code::SecretValueInvalid);
    };
    let same = entry.binding == old.binding
        && raised.rules == kept.rules
        && entry.tags == old.tags
        && entry.signed_gates == old.signed_gates
        && entry.extension_keys_sha256 == old.extension_keys_sha256;
    if !same {
        return Err(Code::SecretBindingMismatch);
    }
    Ok(ManagedPlain {
        content: ManagedContent::Fields(kept.merged(raised)?),
        binding: old.binding,
        inject: old.inject,
        tags: old.tags,
        signed_gates: old.signed_gates,
        extension_keys_sha256: old.extension_keys_sha256,
        entry_nonce: entry.entry_nonce,
        entered_by: entry.entered_by,
        entered_at: entry.entered_at,
    })
}
