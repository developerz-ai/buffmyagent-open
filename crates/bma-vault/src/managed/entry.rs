//! The entry: a [`ManagedPlain`] sealed by the person's browser (or phone, companion, helper) to
//! the entry key, so the version, the gates and the extension switch are chosen where the value
//! is typed, and the app can neither alter them nor reuse the entry.
//!
//! ```text
//! 0x02 (format) ‖ 0x01 (suite) ‖ HPKE enc (65) ‖ HPKE ciphertext and tag
//! ```
//!
//! HPKE base mode, the suite of version 1, empty AAD, `info` the JCS of
//! `{"ctx":"bma-managed/v1/entry","key_id":…,"org":…,"secret":…,"version":…}`. `key_id` is the
//! entry key's id, not the data key's `dk_id`.
//!
//! The entry private key rests as `entry/<key id>`, wrapped by the root with the additional data
//! [`entry_key_aad`]; once unwrapped it is a [`crate::hpke::KeyPair::from_secret_bytes`].

use bma_types::Code;

use super::certificate::EntryPublic;
use super::json::{canonical, object, text};
use super::names::segment;
use super::plain::{self, ManagedPlain};
use super::{FORMAT_MANAGED, ManagedAddress};
use crate::format::{PUBLIC_KEY_LEN, SUITE_V1, TAG_LEN};
use crate::hpke::{self, Decapsulator, KeyPair, PublicKeyBytes};
use crate::random::Random;

/// The context of an entry's HPKE `info`.
pub const ENTRY_CTX: &str = "bma-managed/v1/entry";
/// The context of the entry private key's wrap.
pub const ENTRY_KEY_CTX: &str = "bma-managed/v1/entry-key";

/// What an entry is for: the secret version and the entry key it is sealed to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryInfo {
    /// The org, secret and version the person is entering.
    pub address: ManagedAddress,
    /// The entry key's id.
    pub key_id: String,
}

impl EntryInfo {
    /// The HPKE `info` bytes.
    ///
    /// # Errors
    ///
    /// `X_SECRET_VALUE_INVALID` for a version outside 1 to 2^53 - 1 or a key id that is not a
    /// segment.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Code> {
        segment(&self.key_id)?;
        let tree = self.address.members(vec![
            ("ctx", text(ENTRY_CTX)),
            ("key_id", text(&self.key_id)),
        ])?;
        canonical(&tree, Code::SecretValueInvalid)
    }
}

/// The additional data the root binds to the entry private key's wrap: the JCS of
/// `{"ctx":"bma-managed/v1/entry-key","key_id":…}`.
///
/// # Errors
///
/// `X_SECRET_VALUE_INVALID` for a key id that is not a segment.
pub fn entry_key_aad(key_id: &str) -> Result<Vec<u8>, Code> {
    let tree = object(vec![
        ("ctx", text(ENTRY_KEY_CTX)),
        ("key_id", text(segment(key_id)?)),
    ]);
    canonical(&tree, Code::SecretValueInvalid)
}

/// Seals an entry to a verified entry key.
///
/// # Errors
///
/// `X_SECRET_ENTRY_KEY_STALE` when `info` names another key than `entry`;
/// `X_SECRET_VALUE_INVALID` for a field outside its rule; or as [`Random::fill`].
pub fn seal_entry(
    entry: &EntryPublic,
    info: &EntryInfo,
    plain: &ManagedPlain,
    random: &mut dyn Random,
) -> Result<Vec<u8>, Code> {
    let ephemeral = KeyPair::generate(random)?;
    seal_entry_with_ephemeral(entry, info, plain, &ephemeral)
}

/// [`seal_entry`] with a given ephemeral key: for known-answer vectors only.
///
/// # Errors
///
/// As [`seal_entry`].
pub fn seal_entry_with_ephemeral(
    entry: &EntryPublic,
    info: &EntryInfo,
    plain: &ManagedPlain,
    ephemeral: &KeyPair,
) -> Result<Vec<u8>, Code> {
    if info.key_id != entry.key_id() {
        return Err(Code::SecretEntryKeyStale);
    }
    let text = plain::encode(plain)?;
    let (enc, sealed) =
        hpke::seal_with_ephemeral(entry.public_key(), &info.to_bytes()?, &[], &text, ephemeral)?;
    Ok([&[FORMAT_MANAGED, SUITE_V1][..], &enc, &sealed].concat())
}

/// Opens an entry with the entry key named by `info.key_id`, for the address the app forwarded.
///
/// # Errors
///
/// `X_SECRET_FORMAT_UNSUPPORTED` for an unknown format or suite byte; `X_SECRET_DECRYPT_FAILED`
/// for another key, org, secret, version or key id, or a changed byte; as the plaintext rules
/// (`X_SECRET_VALUE_INVALID` for a value under 4 bytes).
pub fn open_entry(
    receiver: &dyn Decapsulator,
    info: &EntryInfo,
    bytes: &[u8],
) -> Result<ManagedPlain, Code> {
    let rest = match bytes {
        [FORMAT_MANAGED, SUITE_V1, rest @ ..] => rest,
        [_, _, ..] => return Err(Code::SecretFormatUnsupported),
        _ => return Err(Code::SecretDecryptFailed),
    };
    let (enc, sealed) = rest
        .split_first_chunk::<PUBLIC_KEY_LEN>()
        .ok_or(Code::SecretDecryptFailed)?;
    if sealed.len() < TAG_LEN {
        return Err(Code::SecretDecryptFailed);
    }
    let enc: &PublicKeyBytes = enc;
    let info = info.to_bytes().map_err(|_| Code::SecretDecryptFailed)?;
    let text = hpke::open(receiver, enc, &info, &[], sealed)?;
    plain::decode(&text)
}
