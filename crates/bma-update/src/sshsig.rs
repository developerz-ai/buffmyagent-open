//! Ed25519 signatures in OpenSSH's file format (`PROTOCOL.sshsig`), and keys as its one-line public
//! keys. The format is for the install script's sake: on a fresh machine without root the tool that
//! verifies Ed25519 is `ssh-keygen`, and it reads nothing else.
//!
//! What is signed is not the file but `SSHSIG`, a namespace, a hash name and the file's SHA-512. The
//! namespace says what the file is, so a signature on one kind of file is none on another.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha512};

const ALGORITHM: &[u8] = b"ssh-ed25519";
const MAGIC: &[u8] = b"SSHSIG";
const HASH: &[u8] = b"sha512";
const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const END: &str = "-----END SSH SIGNATURE-----";

/// The key of an `ssh-ed25519 <base64> [comment]` line. `None` for anything else.
#[must_use]
pub fn public_key(line: &str) -> Option<VerifyingKey> {
    let mut words = line.split_whitespace();
    if words.next()?.as_bytes() != ALGORITHM {
        return None;
    }
    let blob = STANDARD.decode(words.next()?).ok()?;
    let mut rest = blob.as_slice();
    let named = take(&mut rest)? == ALGORITHM;
    let key = take(&mut rest)?.try_into().ok()?;
    (named && rest.is_empty()).then(|| VerifyingKey::from_bytes(&key).ok())?
}

/// Whether `signature` is `key`'s, over `file` as a `namespace` file. The key a signature file names
/// is not read: only `key` counts.
#[must_use]
pub fn verifies(key: &VerifyingKey, namespace: &str, file: &[u8], signature: &[u8]) -> bool {
    let Some(signature) = parse(namespace.as_bytes(), signature) else {
        return false;
    };
    let mut signed = MAGIC.to_vec();
    for part in [namespace.as_bytes(), b"", HASH, &Sha512::digest(file)] {
        put(&mut signed, part);
    }
    key.verify_strict(&signed, &signature).is_ok()
}

/// The signature inside an armored file made for `namespace` with SHA-512.
fn parse(namespace: &[u8], armored: &[u8]) -> Option<Signature> {
    let text = std::str::from_utf8(armored).ok()?.trim();
    let body = text.strip_prefix(BEGIN)?.strip_suffix(END)?;
    let body: String = body.split_whitespace().collect();
    let blob = STANDARD.decode(body).ok()?;
    let mut rest = blob.strip_prefix(MAGIC)?.strip_prefix(&[0, 0, 0, 1])?;
    let _key = take(&mut rest)?;
    let fits = take(&mut rest)? == namespace && take(&mut rest)?.is_empty();
    let hashed = take(&mut rest)? == HASH;
    let mut signature = take(&mut rest)?;
    let named = take(&mut signature)? == ALGORITHM;
    let bytes = take(&mut signature)?.try_into().ok()?;
    let whole = rest.is_empty() && signature.is_empty();
    (fits && hashed && named && whole).then(|| Signature::from_bytes(&bytes))
}

/// The next length-prefixed string of `rest`.
fn take<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (length, after) = rest.split_first_chunk::<4>()?;
    let length = usize::try_from(u32::from_be_bytes(*length)).ok()?;
    let (part, after) = after.split_at_checked(length)?;
    *rest = after;
    Some(part)
}

fn put(out: &mut Vec<u8>, part: &[u8]) {
    let length = u32::try_from(part.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(part);
}
