//! The display text of a sealed form (plan 104 slice 27, point 5): the last 4 characters of each
//! `token` field of 20 characters or more, in a small envelope of its own, so a person who
//! manages the connection can tell one key from another. Nothing else is ever shown of a sealed
//! value: no length, no hash, nothing of another field type.
//!
//! ```text
//! 0x02 (format) ‖ 0x01 (suite) ‖ dk_id (16) ‖ nonce (12) ‖ AES-256-GCM ciphertext and tag
//! ```
//!
//! Sealed under the data key of the version it describes, with the authenticated data the JCS of
//! `{"ctx":"bma-managed/v1/display","org":…,"secret":…,"version":…}`: it opens for that org,
//! secret and version only, and no longer once that data key is gone. The plaintext is the JCS of
//! `{"last4":{"<field>":"abcd"}}` with one member per sealed `token` field. A field too short to
//! show, or whose last 4 characters are not printable ASCII, holds four spaces instead, so the
//! size of the display envelope says how many `token` fields the form has and nothing about
//! their values.

use bma_canon::Json;
use bma_types::Code;
use zeroize::Zeroizing;

use super::field_type::FieldType;
use super::hierarchy::{DataKey, DkId};
use super::json::{canonical, members, object, parse, string, text};
use super::plain::{ManagedContent, ManagedPlain};
use super::{FORMAT_MANAGED, ManagedAddress};
use crate::aead;
use crate::format::{NONCE_LEN, SUITE_V1, TAG_LEN};
use crate::random::{Random, array};

/// The context of a display envelope's authenticated data.
pub const DISPLAY_CTX: &str = "bma-managed/v1/display";
/// The fewest characters of a `token` whose last 4 are shown.
pub const DISPLAY_MIN_CHARS: usize = 20;
/// How many characters are shown.
pub const DISPLAY_CHARS: usize = 4;
/// What a field with nothing to show holds.
const NOTHING: &str = "    ";

/// The last characters of each sealed `token` field, by name: `None` for one that shows nothing.
pub type Display = Vec<(String, Option<String>)>;

/// The last 4 characters of `value`, when it is text of 20 characters or more that ends in 4
/// printable ASCII characters.
fn last_of(value: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(value).ok()?;
    if text.chars().count() < DISPLAY_MIN_CHARS {
        return None;
    }
    let tail = &value[value.len().checked_sub(DISPLAY_CHARS)?..];
    tail.iter()
        .all(u8::is_ascii_graphic)
        .then(|| String::from_utf8_lossy(tail).into_owned())
}

/// What may be shown of `plain`: one entry per sealed `token` field. Empty for a single value.
#[must_use]
pub fn display_of(plain: &ManagedPlain) -> Display {
    let ManagedContent::Fields(fields) = &plain.content else {
        return Vec::new();
    };
    let token = |name: &str| {
        fields
            .field(name)
            .is_some_and(|f| f.kind == FieldType::Token)
    };
    fields
        .values()
        .filter(|(name, _)| token(name))
        .map(|(name, value)| (name.to_owned(), last_of(value.expose())))
        .collect()
}

fn aad(address: &ManagedAddress) -> Result<Vec<u8>, Code> {
    let tree = address.members(vec![("ctx", text(DISPLAY_CTX))])?;
    canonical(&tree, Code::SecretValueInvalid)
}

/// Seals the display text of `plain` under the data key of `address`.
///
/// # Errors
///
/// `X_SECRET_VALUE_INVALID` for a version outside its range, or as [`Random::fill`].
pub fn seal_display(
    plain: &ManagedPlain,
    address: &ManagedAddress,
    data_key: &DataKey,
    dk_id: &DkId,
    random: &mut dyn Random,
) -> Result<Vec<u8>, Code> {
    let nonce = array(random)?;
    seal_display_with_nonce(plain, address, data_key, dk_id, &nonce)
}

/// [`seal_display`] with a given nonce: for known-answer vectors only.
///
/// # Errors
///
/// As [`seal_display`].
pub fn seal_display_with_nonce(
    plain: &ManagedPlain,
    address: &ManagedAddress,
    data_key: &DataKey,
    dk_id: &DkId,
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, Code> {
    let shown = display_of(plain);
    let last4 = shown
        .iter()
        .map(|(name, last)| (name.as_str(), text(last.as_deref().unwrap_or(NOTHING))))
        .collect();
    let tree = object(vec![("last4", object(last4))]);
    let plaintext = Zeroizing::new(canonical(&tree, Code::SecretValueInvalid)?);
    let sealed = aead::seal(data_key.bytes(), nonce, &aad(address)?, &plaintext)?;
    Ok([&[FORMAT_MANAGED, SUITE_V1][..], &dk_id.0, nonce, &sealed].concat())
}

fn split(bytes: &[u8]) -> Result<(DkId, &[u8], &[u8]), Code> {
    let rest = match bytes {
        [FORMAT_MANAGED, SUITE_V1, rest @ ..] => rest,
        [_, _, ..] => return Err(Code::SecretFormatUnsupported),
        _ => return Err(Code::SecretDecryptFailed),
    };
    let (dk_id, rest) = rest
        .split_first_chunk::<16>()
        .ok_or(Code::SecretDecryptFailed)?;
    let (nonce, body) = rest
        .split_at_checked(NONCE_LEN)
        .ok_or(Code::SecretDecryptFailed)?;
    if body.len() < TAG_LEN {
        return Err(Code::SecretDecryptFailed);
    }
    Ok((DkId(*dk_id), nonce, body))
}

/// The data key a display envelope names, read without a key: the sidecar compares it with the
/// pointer before it opens anything.
///
/// # Errors
///
/// `X_SECRET_FORMAT_UNSUPPORTED` for another format or suite byte; `X_SECRET_DECRYPT_FAILED` for
/// truncated bytes.
pub fn peek_display(bytes: &[u8]) -> Result<DkId, Code> {
    split(bytes).map(|(dk_id, _, _)| dk_id)
}

/// Opens a display envelope for `address`.
///
/// # Errors
///
/// As [`peek_display`]; `X_SECRET_DECRYPT_FAILED` for another org, secret, version or data key,
/// or a changed byte.
pub fn open_display(
    bytes: &[u8],
    address: &ManagedAddress,
    data_key: &DataKey,
) -> Result<Display, Code> {
    let refused = Code::SecretDecryptFailed;
    let (_, nonce, body) = split(bytes)?;
    let aad = aad(address).map_err(|_| refused)?;
    let plaintext: Zeroizing<Vec<u8>> = aead::open(data_key.bytes(), nonce, &aad, body)?;
    let tree = parse(&plaintext, refused)?;
    let m = members(&tree, &["last4"]).ok_or(refused)?;
    let Json::Object(shown) = m[0] else {
        return Err(refused);
    };
    shown
        .iter()
        .map(|(name, last)| {
            let last = string(last).ok_or(refused)?;
            Ok((name.clone(), (last != NOTHING).then_some(last)))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_long_text_ending_in_printable_ascii_shows_its_last_four() {
        let long = "plainwordsonly-wxyz!";
        assert_eq!(long.chars().count(), DISPLAY_MIN_CHARS);
        assert_eq!(last_of(long.as_bytes()).as_deref(), Some("xyz!"));
        // One character short, an ending with a space, a non-ASCII ending, bytes that are no
        // text: nothing.
        assert_eq!(last_of(&long.as_bytes()[1..]), None);
        assert_eq!(last_of(b"plainwordsonly-wx yz"), None);
        assert_eq!(last_of("plainwordsonly-wxyz\u{e9}".as_bytes()), None);
        assert_eq!(last_of(&[0xff; 24]), None);
        // 20 characters, not 20 bytes: 16 characters in 28 bytes are too few.
        let wide = format!("{}abcd", "\u{e9}".repeat(12));
        assert_eq!((wide.chars().count(), wide.len()), (16, 28));
        assert_eq!(last_of(wide.as_bytes()), None);
    }
}
