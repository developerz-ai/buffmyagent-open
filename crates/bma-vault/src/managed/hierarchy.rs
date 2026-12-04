//! The keys below the root: an org key per org, a data key per sealed version.
//!
//! | Key | Wrapped by | Wrap |
//! |---|---|---|
//! | [`OrgKey`] | The root, in the key service | Additional data [`org_key_aad`]: the JCS of `{"org":…}` |
//! | [`DataKey`] | The org key, here | `nonce (12) ‖ AES-256-GCM(data key)`, AAD the JCS of `{"org":…,"secret":…,"version":…}` |
//!
//! Neither key implements `Debug` of its bytes, `Display`, `Clone` or `Serialize`, and both are
//! zeroized when dropped.

use std::fmt;

use bma_types::{Code, OrgId};
use zeroize::Zeroizing;

use super::ManagedAddress;
use super::json::{canonical, object, text};
use crate::aead;
use crate::format::{NONCE_LEN, TAG_LEN, hex};
use crate::random::{Random, array};

/// The length of a wrapped data key: nonce, key, tag.
pub const WRAPPED_DATA_KEY_LEN: usize = NONCE_LEN + 32 + TAG_LEN;

/// The name of one data key: 16 random bytes, 32 lowercase hex characters in object names, the
/// envelope and the pointer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DkId(pub [u8; 16]);

impl DkId {
    /// A new random id.
    ///
    /// # Errors
    ///
    /// As [`Random::fill`].
    pub fn generate(random: &mut dyn Random) -> Result<Self, Code> {
        array(random).map(Self)
    }

    /// 32 lowercase hex characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex(&self.0)
    }

    /// Reads [`Self::to_hex`] back.
    ///
    /// # Errors
    ///
    /// `X_SECRET_VALUE_INVALID` for anything but 32 lowercase hex characters.
    pub fn from_hex(text: &str) -> Result<Self, Code> {
        super::json::hex_array(text)
            .map(Self)
            .ok_or(Code::SecretValueInvalid)
    }
}

macro_rules! key32 {
    ($(#[$doc:meta])+ $name:ident) => {
        $(#[$doc])+
        pub struct $name(Zeroizing<[u8; 32]>);

        impl $name {
            /// A new random key.
            ///
            /// # Errors
            ///
            /// As [`Random::fill`].
            pub fn generate(random: &mut dyn Random) -> Result<Self, Code> {
                array(random).map(|bytes| Self(Zeroizing::new(bytes)))
            }

            /// A key from its 32 bytes: unwrapped by the key service, or a known-answer vector.
            ///
            /// # Errors
            ///
            /// `X_SECRET_DECRYPT_FAILED` when `bytes` is not 32 bytes long.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Code> {
                let array: [u8; 32] = bytes.try_into().map_err(|_| Code::SecretDecryptFailed)?;
                Ok(Self(Zeroizing::new(array)))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "([redacted])"))
            }
        }
    };
}

key32! {
    /// An org key: 32 bytes, made at an org's first secret, stored only wrapped by the root as
    /// `orgkeys/<org>`.
    OrgKey
}

key32! {
    /// A data key: 32 bytes, new for every sealed version, stored only wrapped by the org key as
    /// `dk/<org>/<secret>/<version>/<dk id>`.
    DataKey
}

impl OrgKey {
    /// The bytes, for the key service's wrap under the root and nothing else.
    #[must_use]
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl DataKey {
    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The additional data the key service binds to an org key's wrap: the JCS of `{"org":…}`.
///
/// # Errors
///
/// None in practice: the text is always canonical.
pub fn org_key_aad(org: OrgId) -> Result<Vec<u8>, Code> {
    canonical(
        &object(vec![("org", text(&org.to_string()))]),
        Code::SecretValueInvalid,
    )
}

/// The AAD of a data key wrap: the JCS of `{"org":…,"secret":…,"version":…}`.
///
/// # Errors
///
/// `X_SECRET_VALUE_INVALID` for a version outside 1 to 2^53 - 1.
pub fn data_key_aad(address: &ManagedAddress) -> Result<Vec<u8>, Code> {
    canonical(&address.members(vec![])?, Code::SecretValueInvalid)
}

/// Wraps a data key under the org key with a random nonce.
///
/// # Errors
///
/// As [`data_key_aad`] and [`Random::fill`].
pub fn wrap_data_key(
    org_key: &OrgKey,
    address: &ManagedAddress,
    data_key: &DataKey,
    random: &mut dyn Random,
) -> Result<Vec<u8>, Code> {
    wrap_data_key_with_nonce(org_key, address, data_key, &array(random)?)
}

/// [`wrap_data_key`] with a given nonce: for known-answer vectors only.
///
/// # Errors
///
/// As [`data_key_aad`].
pub fn wrap_data_key_with_nonce(
    org_key: &OrgKey,
    address: &ManagedAddress,
    data_key: &DataKey,
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, Code> {
    let sealed = aead::seal(
        org_key.expose(),
        nonce,
        &data_key_aad(address)?,
        data_key.bytes(),
    )?;
    Ok([&nonce[..], &sealed].concat())
}

/// Opens a wrapped data key.
///
/// # Errors
///
/// `X_SECRET_DECRYPT_FAILED` for another org key, another org, secret or version, a changed byte
/// or a wrong length.
pub fn unwrap_data_key(
    org_key: &OrgKey,
    address: &ManagedAddress,
    wrapped: &[u8],
) -> Result<DataKey, Code> {
    if wrapped.len() != WRAPPED_DATA_KEY_LEN {
        return Err(Code::SecretDecryptFailed);
    }
    let (nonce, sealed) = wrapped.split_at(NONCE_LEN);
    let aad = data_key_aad(address).map_err(|_| Code::SecretDecryptFailed)?;
    let bytes = aead::open(org_key.expose(), nonce, &aad, sealed)?;
    DataKey::from_bytes(&bytes)
}

/// Re-wraps a data key from an old org key to a new one, for org key rotation (`rotate-org`).
///
/// # Errors
///
/// As [`unwrap_data_key`] and [`wrap_data_key`].
pub fn rewrap_data_key(
    old: &OrgKey,
    new: &OrgKey,
    address: &ManagedAddress,
    wrapped: &[u8],
    random: &mut dyn Random,
) -> Result<Vec<u8>, Code> {
    let data_key = unwrap_data_key(old, address, wrapped)?;
    wrap_data_key(new, address, &data_key, random)
}
