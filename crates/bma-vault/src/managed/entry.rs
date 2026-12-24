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
//! An entry made from a setup link (slice 27, point 11) adds `"link"`, the link's single-use
//! id, and `"request"`, the setup request's id or null, to `info` ([`EntryLink`]). Such an entry
//! is bound to the request it answers: forwarded with another request or link id it does not
//! open, and the sidecar takes one entry per link.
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

/// The setup link an entry came from: part of its `info`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryLink {
    /// The link's single-use id.
    pub link: String,
    /// The setup request the link belongs to, or `None` (a renewal, a field asked again).
    pub request: Option<String>,
}

impl EntryInfo {
    /// The HPKE `info` bytes.
    ///
    /// # Errors
    ///
    /// `X_SECRET_VALUE_INVALID` for a version outside 1 to 2^53 - 1 or a key id that is not a
    /// segment.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Code> {
        self.to_bytes_from(None)
    }

    /// The HPKE `info` bytes of an entry that came from `link`; [`Self::to_bytes`] without one.
    ///
    /// # Errors
    ///
    /// As [`Self::to_bytes`], and for a link or request id that is not a segment.
    pub fn to_bytes_from(&self, link: Option<&EntryLink>) -> Result<Vec<u8>, Code> {
        segment(&self.key_id)?;
        let mut all = vec![("ctx", text(ENTRY_CTX)), ("key_id", text(&self.key_id))];
        if let Some(from) = link {
            let request = match &from.request {
                Some(id) => text(segment(id)?),
                None => bma_canon::Json::Null,
            };
            all.extend([("link", text(segment(&from.link)?)), ("request", request)]);
        }
        canonical(&self.address.members(all)?, Code::SecretValueInvalid)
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

/// [`seal_entry`] for an entry that came from a setup link: `link` enters the `info`.
///
/// # Errors
///
/// As [`seal_entry`].
pub fn seal_linked_entry(
    entry: &EntryPublic,
    (info, link): (&EntryInfo, Option<&EntryLink>),
    plain: &ManagedPlain,
    ephemeral: &KeyPair,
) -> Result<Vec<u8>, Code> {
    if info.key_id != entry.key_id() {
        return Err(Code::SecretEntryKeyStale);
    }
    let text = plain::encode(plain)?;
    let info = info.to_bytes_from(link)?;
    let (enc, sealed) =
        hpke::seal_with_ephemeral(entry.public_key(), &info, &[], &text, ephemeral)?;
    Ok([&[FORMAT_MANAGED, SUITE_V1][..], &enc, &sealed].concat())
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
    seal_linked_entry(entry, (info, None), plain, ephemeral)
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
    open_linked_entry(receiver, (info, None), bytes)
}

/// [`open_entry`] for an entry the app forwarded with a setup link: it opens only if it was
/// sealed for exactly that link and request.
///
/// # Errors
///
/// As [`open_entry`]; `X_SECRET_DECRYPT_FAILED` for another link or request, or none.
pub fn open_linked_entry(
    receiver: &dyn Decapsulator,
    (info, link): (&EntryInfo, Option<&EntryLink>),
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
    let info = info
        .to_bytes_from(link)
        .map_err(|_| Code::SecretDecryptFailed)?;
    let text = hpke::open(receiver, enc, &info, &[], sealed)?;
    plain::decode(&text)
}
