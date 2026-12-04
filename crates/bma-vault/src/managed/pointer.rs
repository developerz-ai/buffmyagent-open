//! The pointer `active/<org>/<secret>`: the one authority on which version of a secret opens.
//! Written only by the sidecar's `activate` and `destroy`, with a compare-and-swap on the object's
//! generation (the key service's). Its text is the JCS of
//! `{"aad_sha256":…,"dk_id":…,"state":"active"|"destroyed","version":…}`, both digests in
//! lowercase hex.

use bma_types::Code;

use super::hierarchy::DkId;
use super::json::{canonical, hex_array, integer, members, number, object, parse, string, text};
use crate::format::{MAX_INTEGER, hex};

/// Whether the pointer's version opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PointerState {
    /// The version and data key it names open.
    Active,
    /// The secret was destroyed: nothing opens, and the pointer never moves again.
    Destroyed,
}

impl PointerState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Destroyed => "destroyed",
        }
    }
}

/// The active version of one secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pointer {
    /// The active version, from 1. `0` only in [`Pointer::NOTHING`].
    pub version: u64,
    /// The data key that version was sealed under.
    pub dk_id: DkId,
    /// SHA-256 of the envelope's AAD (`EnvelopeHeader::aad_sha256`).
    pub aad_sha256: [u8; 32],
    /// Active or destroyed.
    pub state: PointerState,
}

impl Pointer {
    /// "Nothing is active yet": version 0, no data key. It names no envelope (a version is at
    /// least 1), so nothing opens under it. It exists so that the first activation is a
    /// compare-and-swap on an object like every later one, which is what lets a candidate of
    /// version 1 be abandoned atomically (`bma-managed`, `abandon.rs`).
    pub const NOTHING: Self = Self {
        version: 0,
        dk_id: DkId([0; 16]),
        aad_sha256: [0; 32],
        state: PointerState::Active,
    };

    /// The JCS bytes stored in the object.
    ///
    /// # Errors
    ///
    /// `X_SECRET_VALUE_INVALID` for a version outside 1 to 2^53 - 1, [`Pointer::NOTHING`] apart.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Code> {
        if !(1..=MAX_INTEGER).contains(&self.version) && *self != Self::NOTHING {
            return Err(Code::SecretValueInvalid);
        }
        canonical(
            &object(vec![
                ("aad_sha256", text(&hex(&self.aad_sha256))),
                ("dk_id", text(&self.dk_id.to_hex())),
                ("state", text(self.state.as_str())),
                ("version", integer(self.version)),
            ]),
            Code::SecretValueInvalid,
        )
    }

    /// Reads the object back, strictly: an unknown member, a wrong type or any spelling other
    /// than [`Self::to_bytes`]'s is refused.
    ///
    /// # Errors
    ///
    /// `X_SECRET_FORMAT_UNSUPPORTED`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Code> {
        let refused = Code::SecretFormatUnsupported;
        let tree = parse(bytes, refused)?;
        let m = members(&tree, &["aad_sha256", "dk_id", "state", "version"]).ok_or(refused)?;
        let state = match string(m[2]).as_deref() {
            Some("active") => PointerState::Active,
            Some("destroyed") => PointerState::Destroyed,
            _ => return Err(refused),
        };
        let pointer = Self {
            aad_sha256: string(m[0])
                .and_then(|digest| hex_array(&digest))
                .ok_or(refused)?,
            dk_id: DkId::from_hex(&string(m[1]).ok_or(refused)?).map_err(|_| refused)?,
            state,
            version: number(m[3], MAX_INTEGER).ok_or(refused)?,
        };
        (pointer.to_bytes().map_err(|_| refused)? == bytes)
            .then_some(pointer)
            .ok_or(refused)
    }
}
