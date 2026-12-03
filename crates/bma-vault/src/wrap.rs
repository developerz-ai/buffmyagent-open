//! Item key wraps: `0x01`, `0x01`, HPKE `enc` (65), sealed item key (48). The HPKE `info` is the
//! JCS of `{"ctx":"bma-vault/v1/wrap","item":…,"org":…,"recipient":<sha256 of the recipient
//! public key>,"version":…}`: a wrap opens only for its recipient, item, version and org.

use bma_types::Code;

use crate::format::{FORMAT_V1, PUBLIC_KEY_LEN, SUITE_V1, sha256_hex, strip_header};
use crate::hpke::{self, Decapsulator, PublicKeyBytes};
use crate::item::ItemAddress;
use crate::keys::ItemKey;
use crate::random::Random;

/// The length of a wrap.
pub const WRAP_LEN: usize = 2 + PUBLIC_KEY_LEN + 32 + 16;

fn info(address: &ItemAddress, recipient: &PublicKeyBytes) -> Result<Vec<u8>, Code> {
    address.context(
        "bma-vault/v1/wrap",
        &[("recipient", &sha256_hex(recipient))],
    )
}

/// Wraps an item key to one recipient's HPKE public key.
///
/// # Errors
///
/// `X_SECRET_VALUE_INVALID` when `recipient` is not a P-256 point, or as [`Random::fill`].
pub fn wrap_item_key(
    address: &ItemAddress,
    key: &ItemKey,
    recipient: &PublicKeyBytes,
    random: &mut dyn Random,
) -> Result<Vec<u8>, Code> {
    let (enc, sealed) = hpke::seal(
        recipient,
        &info(address, recipient)?,
        &[],
        key.bytes(),
        random,
    )?;
    Ok([&[FORMAT_V1, SUITE_V1][..], &enc, &sealed].concat())
}

/// Opens a wrap with the recipient's key.
///
/// # Errors
///
/// `X_SECRET_FORMAT_UNSUPPORTED` for an unknown byte; `X_SECRET_DECRYPT_FAILED` for a wrap made
/// for another recipient, item, version or org, or a changed byte.
pub fn unwrap_item_key(
    address: &ItemAddress,
    wrap: &[u8],
    receiver: &dyn Decapsulator,
) -> Result<ItemKey, Code> {
    let rest = strip_header(wrap)?;
    if wrap.len() != WRAP_LEN {
        return Err(Code::SecretDecryptFailed);
    }
    let (enc, sealed) = rest
        .split_at_checked(PUBLIC_KEY_LEN)
        .ok_or(Code::SecretDecryptFailed)?;
    let enc: PublicKeyBytes = enc.try_into().map_err(|_| Code::SecretDecryptFailed)?;
    let info = info(address, receiver.public_key()).map_err(|_| Code::SecretDecryptFailed)?;
    let key = hpke::open(receiver, &enc, &info, &[], sealed)?;
    ItemKey::from_bytes(&key)
}
