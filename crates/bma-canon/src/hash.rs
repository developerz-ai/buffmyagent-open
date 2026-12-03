//! The request hash and the item list hash of a bulk call.

use std::fmt;

use subtle::ConstantTimeEq;

use crate::jcs::{Json, canonicalize_to_bytes};
use crate::parts::{sha256, to_hex};

/// SHA-256 of a request's canonical bytes. Equality runs in constant time, since a verifier
/// compares a hash it computed with one an approval carries.
#[derive(Clone, Copy)]
pub struct RequestHash([u8; 32]);

impl RequestHash {
    /// The hash of some canonical bytes.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self(sha256(bytes))
    }

    /// A hash from its 32 bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The 32 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The 64 lowercase hex characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        to_hex(&self.0)
    }
}

impl PartialEq for RequestHash {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for RequestHash {}

impl fmt::Debug for RequestHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "RequestHash({})", self.to_hex())
    }
}

impl fmt::Display for RequestHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_hex())
    }
}

/// The item list hash of a bulk call: SHA-256 of the JCS of the array of lowercase hex request
/// hashes, in item order. Reordering the items changes it.
#[must_use]
pub fn list_hash(hashes: &[RequestHash]) -> RequestHash {
    let items = hashes
        .iter()
        .map(|hash| Json::String(hash.to_hex()))
        .collect();
    // An array of hex strings always has a canonical form; the fallback is never taken.
    let bytes = canonicalize_to_bytes(&Json::Array(items), "items").unwrap_or_default();
    RequestHash::of(&bytes)
}
