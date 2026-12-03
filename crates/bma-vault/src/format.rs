//! Format version 1: the bytes every sealed thing starts with, and the encodings shared by the
//! modules. A reader that meets a byte it does not know refuses with
//! `X_SECRET_FORMAT_UNSUPPORTED` and never guesses.

use bma_canon::{Json, canonicalize};
use bma_types::Code;
use sha2::{Digest, Sha256};

/// The format byte of version 1. A new format is a new byte and new vectors.
pub const FORMAT_V1: u8 = 0x01;
/// The suite byte of version 1: HPKE DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM.
pub const SUITE_V1: u8 = 0x01;
/// The length of an AES-GCM nonce.
pub const NONCE_LEN: usize = 12;
/// The length of an AES-GCM tag.
pub const TAG_LEN: usize = 16;
/// The length of an uncompressed SEC1 P-256 public key, which is also HPKE's `enc`.
pub const PUBLIC_KEY_LEN: usize = 65;

/// Checks the two leading bytes of a sealed item or a wrap and answers the rest.
pub(crate) fn strip_header(bytes: &[u8]) -> Result<&[u8], Code> {
    match bytes {
        [FORMAT_V1, SUITE_V1, rest @ ..] => Ok(rest),
        [_, _, ..] => Err(Code::SecretFormatUnsupported),
        _ => Err(Code::SecretDecryptFailed),
    }
}

/// SHA-256 as 64 lowercase hex characters.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// Lowercase hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

/// The JCS text of a context object made of string and integer members. Used for every AAD,
/// HPKE `info` and signed statement of the format, so two implementations bind the same bytes.
pub(crate) fn context(members: &[(&str, ContextValue<'_>)]) -> Result<Vec<u8>, Code> {
    let object = Json::Object(
        members
            .iter()
            .map(|(key, value)| ((*key).to_owned(), value.to_json()))
            .collect(),
    );
    canonicalize(&object, "context")
        .map(String::into_bytes)
        .map_err(|_| Code::SecretValueInvalid)
}

/// One member value of a context object.
#[derive(Clone, Copy)]
pub(crate) enum ContextValue<'a> {
    Text(&'a str),
    Integer(u64),
}

impl ContextValue<'_> {
    fn to_json(self) -> Json {
        match self {
            Self::Text(text) => Json::String(text.to_owned()),
            // Every integer of the format is at most 2^53 - 1, checked where it enters.
            #[allow(clippy::cast_precision_loss)]
            Self::Integer(value) => Json::Number(value as f64),
        }
    }
}

/// The largest integer the format writes: JCS numbers are doubles.
pub const MAX_INTEGER: u64 = (1 << 53) - 1;
