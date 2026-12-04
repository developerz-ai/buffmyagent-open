//! The envelope the app stores: a [`ManagedPlain`] under its data key.
//!
//! ```text
//! 0x02 (format) ‖ 0x01 (suite) ‖ root_version (u32 BE) ‖ dk_id (16)
//!   ‖ header length (u32 BE) ‖ header: the AAD's JCS (EnvelopeAad), in clear
//!   ‖ nonce (12) ‖ AES-256-GCM ciphertext and tag, AAD = the header
//! ```
//!
//! `root_version` names the root key version that wrapped the org key, `dk_id` the data key
//! object. Neither is in the AAD: a changed `dk_id` names another key, which does not open, and
//! the sidecar compares it with the pointer first. Org, secret and version are read from the
//! request address and must equal the header's.

use bma_types::Code;
use zeroize::Zeroizing;

use super::aad::EnvelopeAad;
use super::hierarchy::{DataKey, DkId};
use super::plain::{self, ManagedPlain};
use super::{FORMAT_MANAGED, ManagedAddress};
use crate::aead;
use crate::format::{NONCE_LEN, SUITE_V1, TAG_LEN};
use crate::random::{Random, array};

/// The longest header a reader accepts.
pub const MAX_HEADER: usize = 64 * 1024;
/// The fixed bytes before the header: format, suite, root version, `dk_id`, header length.
pub const PREFIX_LEN: usize = 2 + 4 + 16 + 4;

/// What an envelope says about itself, read without any key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvelopeHeader {
    /// The root key version that wrapped the org key.
    pub root_version: u32,
    /// The data key object it was sealed under.
    pub dk_id: DkId,
    /// The authenticated data, parsed.
    pub aad: EnvelopeAad,
    /// SHA-256 of the AAD bytes: what the pointer records.
    pub aad_sha256: [u8; 32],
}

struct Parts<'a> {
    root_version: u32,
    dk_id: DkId,
    header: &'a [u8],
    nonce: &'a [u8],
    body: &'a [u8],
}

fn take<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N], Code> {
    let (head, tail) = rest
        .split_first_chunk::<N>()
        .ok_or(Code::SecretDecryptFailed)?;
    *rest = tail;
    Ok(*head)
}

fn split(bytes: &[u8]) -> Result<Parts<'_>, Code> {
    let mut rest = match bytes {
        [FORMAT_MANAGED, SUITE_V1, rest @ ..] => rest,
        [_, _, ..] => return Err(Code::SecretFormatUnsupported),
        _ => return Err(Code::SecretDecryptFailed),
    };
    let root_version = u32::from_be_bytes(take(&mut rest)?);
    let dk_id = DkId(take(&mut rest)?);
    let length = usize::try_from(u32::from_be_bytes(take(&mut rest)?))
        .map_err(|_| Code::SecretFormatUnsupported)?;
    if length > MAX_HEADER {
        return Err(Code::SecretFormatUnsupported);
    }
    let (header, rest) = rest
        .split_at_checked(length)
        .ok_or(Code::SecretDecryptFailed)?;
    let (nonce, body) = rest
        .split_at_checked(NONCE_LEN)
        .ok_or(Code::SecretDecryptFailed)?;
    if body.len() < TAG_LEN {
        return Err(Code::SecretDecryptFailed);
    }
    Ok(Parts {
        root_version,
        dk_id,
        header,
        nonce,
        body,
    })
}

/// Reads the header of an envelope, without a key: the sidecar's first step, to compare the
/// version and `dk_id` with the pointer and to read the gates.
///
/// # Errors
///
/// `X_SECRET_FORMAT_UNSUPPORTED` for an unknown format or suite byte, an over-long or malformed
/// header; `X_SECRET_DECRYPT_FAILED` for truncated bytes.
pub fn peek_envelope(bytes: &[u8]) -> Result<EnvelopeHeader, Code> {
    let parts = split(bytes)?;
    let aad = EnvelopeAad::from_bytes(parts.header)?;
    let aad_sha256 = aad.sha256()?;
    Ok(EnvelopeHeader {
        root_version: parts.root_version,
        dk_id: parts.dk_id,
        aad,
        aad_sha256,
    })
}

/// Seals a plaintext for `address` under a new data key, with a random nonce. The caller made
/// `data_key` and `dk_id` for this seal and writes the wrapped key as a candidate.
///
/// # Errors
///
/// `X_SECRET_VALUE_INVALID` for a field outside its rule (a binding that does not parse, an
/// extension switch on a `prod`, `production`, `payments` or `deploy` secret, or beside signed
/// gates), or as [`Random::fill`].
pub fn seal_envelope(
    plain: &ManagedPlain,
    address: &ManagedAddress,
    data_key: &DataKey,
    root_version: u32,
    dk_id: &DkId,
    random: &mut dyn Random,
) -> Result<Vec<u8>, Code> {
    let nonce = array(random)?;
    seal_envelope_with_nonce(plain, address, data_key, root_version, dk_id, &nonce)
}

/// [`seal_envelope`] with a given nonce: for known-answer vectors only. Every seal has a new
/// data key, so a nonce is never used twice under one key.
///
/// # Errors
///
/// As [`seal_envelope`].
pub fn seal_envelope_with_nonce(
    plain: &ManagedPlain,
    address: &ManagedAddress,
    data_key: &DataKey,
    root_version: u32,
    dk_id: &DkId,
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, Code> {
    let text = plain::encode(plain)?;
    let header = EnvelopeAad::of(address, plain)?.to_bytes()?;
    if header.len() > MAX_HEADER {
        return Err(Code::SecretValueInvalid);
    }
    let length = u32::try_from(header.len()).map_err(|_| Code::SecretValueInvalid)?;
    let sealed = aead::seal(data_key.bytes(), nonce, &header, &text)?;
    Ok([
        &[FORMAT_MANAGED, SUITE_V1][..],
        &root_version.to_be_bytes(),
        &dk_id.0,
        &length.to_be_bytes(),
        &header,
        nonce,
        &sealed,
    ]
    .concat())
}

/// Opens an envelope for `address`, the org, secret and version of the request.
///
/// # Errors
///
/// As [`peek_envelope`]; `X_SECRET_DECRYPT_FAILED` for another address, another data key, a
/// changed byte, or a plaintext whose hosts, ports, inject, fields, gates or extension keys differ
/// from the AAD's.
pub fn open_envelope(
    bytes: &[u8],
    address: &ManagedAddress,
    data_key: &DataKey,
) -> Result<ManagedPlain, Code> {
    let parts = split(bytes)?;
    let aad = EnvelopeAad::from_bytes(parts.header)?;
    if aad.address != *address {
        return Err(Code::SecretDecryptFailed);
    }
    let text: Zeroizing<Vec<u8>> =
        aead::open(data_key.bytes(), parts.nonce, parts.header, parts.body)?;
    let plain = plain::decode(&text)?;
    aad.matches(&plain)
        .then_some(plain)
        .ok_or(Code::SecretDecryptFailed)
}
