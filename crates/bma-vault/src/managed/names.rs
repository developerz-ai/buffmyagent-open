//! The object names of the key store bucket. Each name is built here and nowhere else, from
//! typed identifiers and from free segments (a key id, an entry nonce) that are checked to stay
//! inside their one path segment: `[A-Za-z0-9_-]`, 1 to 128 characters.
//!
//! | Object | Holds |
//! |---|---|
//! | `orgkeys/<org>` | The org key, wrapped by the root |
//! | `dk/<org>/<secret>/<version>/<dk id>` | A data key, wrapped by the org key |
//! | `active/<org>/<secret>` | The [`super::Pointer`] |
//! | `entry/<key id>` | The entry private key, wrapped by the root |
//! | `consumed/<org>/<nonce>` | Created once per entry: an entry seals once |

use std::str::FromStr;

use bma_types::{Code, ItemId, OrgId};

use super::ManagedAddress;
use super::hierarchy::DkId;
use crate::format::MAX_INTEGER;

/// The longest free segment.
pub const MAX_SEGMENT: usize = 128;

/// Checks that `text` is one path segment: `[A-Za-z0-9_-]{1,128}`.
///
/// # Errors
///
/// `X_SECRET_VALUE_INVALID` for anything else: empty, too long, `/`, `.`, `%` or any other byte.
pub fn segment(text: &str) -> Result<&str, Code> {
    let allowed = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-');
    ((1..=MAX_SEGMENT).contains(&text.len()) && text.bytes().all(allowed))
        .then_some(text)
        .ok_or(Code::SecretValueInvalid)
}

/// `orgkeys/<org>`.
#[must_use]
pub fn org_key_object(org: OrgId) -> String {
    format!("orgkeys/{org}")
}

/// `dk/<org>/<secret>/`: every data key of one secret, for a listing.
#[must_use]
pub fn data_key_prefix(org: OrgId, secret: ItemId) -> String {
    format!("dk/{org}/{secret}/")
}

/// `dk/<org>/<secret>/<version>/`: the candidates of one version.
///
/// # Errors
///
/// `X_SECRET_VALUE_INVALID` for a version outside 1 to 2^53 - 1.
pub fn data_key_version_prefix(address: &ManagedAddress) -> Result<String, Code> {
    address.check()?;
    Ok(format!(
        "dk/{}/{}/{}/",
        address.org, address.secret, address.version
    ))
}

/// `dk/<org>/<secret>/<version>/<dk id hex>`.
///
/// # Errors
///
/// As [`data_key_version_prefix`].
pub fn data_key_object(address: &ManagedAddress, dk_id: &DkId) -> Result<String, Code> {
    Ok(data_key_version_prefix(address)? + &dk_id.to_hex())
}

/// Reads a data key object name back, for the sweep.
///
/// # Errors
///
/// `X_SECRET_VALUE_INVALID` for a name that is not exactly what [`data_key_object`] writes.
pub fn parse_data_key_object(name: &str) -> Result<(ManagedAddress, DkId), Code> {
    let parts: Vec<&str> = name.split('/').collect();
    let [prefix, org, secret, version, dk_id] = parts.as_slice() else {
        return Err(Code::SecretValueInvalid);
    };
    let version = (*version)
        .parse::<u64>()
        .map_err(|_| Code::SecretValueInvalid)?;
    let address = ManagedAddress {
        org: OrgId::from_str(org).map_err(|_| Code::SecretValueInvalid)?,
        secret: ItemId::from_str(secret).map_err(|_| Code::SecretValueInvalid)?,
        version,
    };
    let dk_id = DkId::from_hex(dk_id)?;
    // One spelling: `01` or `+1` as a version, or an upper-case id, is not this name.
    (*prefix == "dk" && version <= MAX_INTEGER && data_key_object(&address, &dk_id)? == name)
        .then_some((address, dk_id))
        .ok_or(Code::SecretValueInvalid)
}

/// `active/<org>/<secret>`.
#[must_use]
pub fn active_object(org: OrgId, secret: ItemId) -> String {
    format!("active/{org}/{secret}")
}

/// `entry/<key id>`.
///
/// # Errors
///
/// As [`segment`].
pub fn entry_key_object(key_id: &str) -> Result<String, Code> {
    Ok(format!("entry/{}", segment(key_id)?))
}

/// `consumed/<org>/<nonce>`, created only if absent when an entry is sealed.
///
/// # Errors
///
/// As [`segment`].
pub fn consumed_object(org: OrgId, nonce: &str) -> Result<String, Code> {
    Ok(format!("consumed/{org}/{}", segment(nonce)?))
}
