//! Sealing an item: `0x01` (format), `0x01` (suite), nonce (12), AES-256-GCM ciphertext and tag.
//! The AAD is the JCS of `{"ctx":"bma-vault/v1/item","item":…,"org":…,"version":…}`, so a
//! ciphertext moved to another item, version or org fails authentication.

use bma_types::{Code, ItemId, OrgId};

use crate::aead;
use crate::format::{
    ContextValue, FORMAT_V1, MAX_INTEGER, NONCE_LEN, SUITE_V1, context, strip_header,
};
use crate::keys::ItemKey;
use crate::plain::ItemPlain;
use crate::random::{Random, array};
use crate::{plain_json, plain_read};

/// Which item version a ciphertext belongs to. Bound into every AAD and HPKE `info`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ItemAddress {
    /// The org that owns the item.
    pub org: OrgId,
    /// The item.
    pub item: ItemId,
    /// The version, from 1. Each version has its own item key.
    pub version: u64,
}

impl ItemAddress {
    /// The context object of `ctx`, with this address's members.
    pub(crate) fn context(&self, ctx: &str, extra: &[(&str, &str)]) -> Result<Vec<u8>, Code> {
        if !(1..=MAX_INTEGER).contains(&self.version) {
            return Err(Code::SecretValueInvalid);
        }
        let org = self.org.to_string();
        let item = self.item.to_string();
        let mut members = vec![
            ("ctx", ContextValue::Text(ctx)),
            ("item", ContextValue::Text(&item)),
            ("org", ContextValue::Text(&org)),
            ("version", ContextValue::Integer(self.version)),
        ];
        members.extend(
            extra
                .iter()
                .map(|(key, value)| (*key, ContextValue::Text(value))),
        );
        context(&members)
    }
}

/// Seals a plaintext under its item key with a random nonce.
///
/// # Errors
///
/// `X_SECRET_VALUE_INVALID` for a field outside its rule, or as [`Random::fill`].
pub fn seal_item(
    address: &ItemAddress,
    plain: &ItemPlain,
    key: &ItemKey,
    random: &mut dyn Random,
) -> Result<Vec<u8>, Code> {
    seal_item_with_nonce(address, plain, key, &array(random)?)
}

/// [`seal_item`] with a given nonce: for known-answer vectors only. A nonce is used once per
/// item key, and every item version has a new key.
///
/// # Errors
///
/// As [`seal_item`].
pub fn seal_item_with_nonce(
    address: &ItemAddress,
    plain: &ItemPlain,
    key: &ItemKey,
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, Code> {
    let aad = address.context("bma-vault/v1/item", &[])?;
    let text = plain_json::encode(plain)?;
    let sealed = aead::seal(key.bytes(), nonce, &aad, &text)?;
    Ok([&[FORMAT_V1, SUITE_V1][..], nonce, &sealed].concat())
}

/// Opens a sealed item.
///
/// # Errors
///
/// `X_SECRET_FORMAT_UNSUPPORTED` for an unknown format or suite byte, or a plaintext that is not
/// one; `X_SECRET_DECRYPT_FAILED` for a wrong key, address or a changed byte.
pub fn open_item(address: &ItemAddress, sealed: &[u8], key: &ItemKey) -> Result<ItemPlain, Code> {
    let rest = strip_header(sealed)?;
    let (nonce, body) = rest
        .split_at_checked(NONCE_LEN)
        .ok_or(Code::SecretDecryptFailed)?;
    let aad = address
        .context("bma-vault/v1/item", &[])
        .map_err(|_| Code::SecretDecryptFailed)?;
    let text = aead::open(key.bytes(), nonce, &aad, body)?;
    plain_read::decode(&text)
}
