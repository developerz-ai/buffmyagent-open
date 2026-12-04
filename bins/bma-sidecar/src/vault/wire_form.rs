//! The bodies slice 27 adds to the vault routes: a seal's setup link and `carry`, the display
//! route's body, and the optional display envelope of a seal's answer. As strict as `wire.rs`.

use bma_exec::schema::b64;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};

use super::wire::Address;

/// A request or link id: null, or `[A-Za-z0-9_-]{1,128}`, the contract's pattern. Anything else
/// is a body that does not parse (HTTP 400).
pub fn segment<'de, D: Deserializer<'de>>(from: D) -> Result<Option<String>, D::Error> {
    match Option::<String>::deserialize(from)? {
        Some(id) if bma_vault::managed::names::segment(&id).is_err() => {
            Err(D::Error::custom("an id is 1 to 128 of A-Z a-z 0-9 _ -"))
        }
        id => Ok(id),
    }
}

/// `carry` of a seal: the active envelope the entry's field is added to.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Carry {
    /// The active envelope of `version - 1`.
    #[serde(with = "b64")]
    pub envelope: Vec<u8>,
}

/// `POST /v1/vault/display`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisplayBody {
    /// The org, secret and version the display envelope was sealed with.
    #[serde(flatten)]
    pub address: Address,
    /// The `display_sealed` of that version's seal.
    #[serde(with = "b64")]
    pub display_sealed: Vec<u8>,
}

/// A binary field of an answer, base64url: `Option<Binary>` is that, or null.
#[derive(Serialize)]
#[serde(transparent)]
pub struct Binary(#[serde(with = "b64")] pub Vec<u8>);
