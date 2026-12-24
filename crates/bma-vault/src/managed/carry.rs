//! Raising a field to secret later (plan 104 slice 25, step 18): a pure function from the active
//! plaintext and an entry that holds only the raised fields to the plaintext of the next version.
//!
//! The person typed one value, so nothing else may move. The entry states the hosts, the rules,
//! the tags, the gates and the extension keys it believes the secret has, and each must equal
//! what was sealed, exactly. It lists the raised fields and no other, each as the old form lists
//! it: a plain field, with its label and type. The sealed fields of the old version are kept, the
//! raised ones are added, and the result is sealed as version `n + 1` under a new data key.
//!
//! Under signed gates an approver agrees first ([`CarryStatement`]). A rule may write a raised
//! field (an account in a path, a tenant header), and once sealed it is in no approval: the
//! person who reads approvals must know that its value was set, and by which entry. The statement
//! is the JCS of `{"ctx":"bma.managed-carry.v1","entry_sha256":…,"exp":…,"fields":[…],"org":…,
//! "secret":…,"version":…}`: `version` is the version the carry makes, `fields` the raised names,
//! sorted, and `entry_sha256` the digest of the one entry it lets in. An entry seals once, so a
//! statement is used once.

use bma_types::Code;

use super::ManagedAddress;
use super::json::{
    canonical, integer, is_sha256_hex, is_sorted_set, members, number, parse, sorted_set, string,
    strings, text, texts,
};
use super::plain::{ManagedContent, ManagedPlain};
use crate::format::MAX_INTEGER;
use crate::managed::fields::{MAX_FIELDS, is_field_name};

/// The context of a carry statement.
pub const CARRY_CTX: &str = "bma.managed-carry.v1";

/// The statement an approver of the secret signs before fields of it are raised
/// (`POST /v1/vault/seal` with `carry`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CarryStatement {
    /// The org, the secret and the version the carry makes.
    pub address: ManagedAddress,
    /// The names of the raised fields, sorted, without repeats.
    pub fields: Vec<String>,
    /// SHA-256 of the entry ciphertext, lowercase hex.
    pub entry_sha256: String,
    /// Unix seconds: from this moment the statement lets nothing in.
    pub exp: u64,
}

impl CarryStatement {
    /// The canonical bytes the approver signs.
    ///
    /// # Errors
    ///
    /// `X_SECRET_VALUE_INVALID` for a version outside 1 to 2^53 - 1, an `exp` over 2^53 - 1, a
    /// digest that is not 64 lowercase hex characters, or no field, over 20, or a name that is
    /// not a field name.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Code> {
        let fields = sorted_set(self.fields.clone());
        let valid = self.exp <= MAX_INTEGER
            && is_sha256_hex(&self.entry_sha256)
            && (1..=MAX_FIELDS).contains(&fields.len())
            && fields.iter().all(|name| is_field_name(name));
        if !valid {
            return Err(Code::SecretValueInvalid);
        }
        let tree = self.address.members(vec![
            ("ctx", text(CARRY_CTX)),
            ("entry_sha256", text(&self.entry_sha256)),
            ("exp", integer(self.exp)),
            ("fields", texts(&fields)),
        ])?;
        canonical(&tree, Code::SecretValueInvalid)
    }

    /// Reads a statement, strictly: only the one spelling [`Self::to_bytes`] writes.
    ///
    /// # Errors
    ///
    /// `X_SECRET_FORMAT_UNSUPPORTED`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Code> {
        let refused = Code::SecretFormatUnsupported;
        let tree = parse(bytes, refused)?;
        let keys = [
            "ctx",
            "entry_sha256",
            "exp",
            "fields",
            "org",
            "secret",
            "version",
        ];
        let m = members(&tree, &keys).ok_or(refused)?;
        if string(m[0]).as_deref() != Some(CARRY_CTX) {
            return Err(refused);
        }
        let statement = Self {
            address: ManagedAddress::from_members(m[4], m[5], m[6]).ok_or(refused)?,
            fields: strings(m[3])
                .filter(|names| is_sorted_set(names))
                .ok_or(refused)?,
            entry_sha256: string(m[1]).ok_or(refused)?,
            exp: number(m[2], MAX_INTEGER).ok_or(refused)?,
        };
        (statement.to_bytes().map_err(|_| refused)? == bytes)
            .then_some(statement)
            .ok_or(refused)
    }
}

/// The next version's plaintext: `old` with the fields of `entry` added. `entered_by`,
/// `entered_at`, the entry nonce and the request are the entry's.
///
/// # Errors
///
/// `X_SECRET_BINDING_MISMATCH` when the entry changes a host, a port, the database, a rule, a
/// tag, the signed gates or the extension keys; `X_SECRET_VALUE_INVALID` when either side is a
/// single value, when the entry lists anything but plain fields of the old form as that form
/// lists them, each with its value, or when the result breaks a rule of
/// [`super::fields::check`].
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
