//! The fake's root keys: 32-byte AES-256-GCM keys in `root/<version>`, versions from 1. A wrap is
//! a 12-byte nonce followed by the ciphertext of the caller's bytes under the caller's
//! additional data. The keys are read from disk for each call and zeroized after it.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Nonce, Payload};
use zeroize::Zeroizing;

use super::disk::{io, write_atomic};
use crate::error::KeyError;
use crate::types::{RootVersion, Wrapped};

const KEY_BYTES: usize = 32;
const NONCE_BYTES: usize = 12;

fn random(len: usize) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let mut out = Zeroizing::new(vec![0u8; len]);
    getrandom::fill(&mut out).map_err(|_| KeyError::Unavailable)?;
    Ok(out)
}

/// The highest version on disk, if any.
pub(crate) fn current(dir: &Path) -> Result<Option<RootVersion>, KeyError> {
    let mut highest = None;
    for entry in fs::read_dir(dir.join("root")).map_err(io)? {
        let name = entry.map_err(io)?.file_name();
        let version = name
            .to_str()
            .and_then(|text| text.parse::<u32>().ok())
            .ok_or(KeyError::Invalid)?;
        highest = highest.max(Some(RootVersion(version)));
    }
    Ok(highest)
}

/// Adds the next version. Caller holds the exclusive lock.
pub(crate) fn add(dir: &Path) -> Result<RootVersion, KeyError> {
    let next = match current(dir)? {
        Some(RootVersion(v)) => v.checked_add(1).ok_or(KeyError::Invalid)?,
        None => 1,
    };
    let key = random(KEY_BYTES)?;
    write_atomic(dir, &dir.join("root").join(next.to_string()), &key)?;
    Ok(RootVersion(next))
}

fn load(dir: &Path, version: RootVersion) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    match fs::read(dir.join("root").join(version.0.to_string())) {
        Ok(key) if key.len() == KEY_BYTES => Ok(Zeroizing::new(key)),
        Ok(_) => Err(KeyError::Invalid),
        Err(error) if error.kind() == ErrorKind::NotFound => Err(KeyError::Invalid),
        Err(error) => Err(io(error)),
    }
}

fn cipher(key: &[u8]) -> Result<Aes256Gcm, KeyError> {
    Aes256Gcm::new_from_slice(key).map_err(|_| KeyError::Invalid)
}

/// Wraps under `version`.
pub(crate) fn wrap(
    dir: &Path,
    version: RootVersion,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Wrapped, KeyError> {
    let key = load(dir, version)?;
    let nonce_bytes = random(NONCE_BYTES)?;
    let nonce = Nonce::<Aes256Gcm>::try_from(&nonce_bytes[..]).map_err(|_| KeyError::Invalid)?;
    let sealed = cipher(&key)?
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| KeyError::Invalid)?;
    let mut bytes = nonce_bytes.to_vec();
    bytes.extend_from_slice(&sealed);
    Ok(Wrapped {
        root_version: version,
        bytes,
    })
}

/// Unwraps under the version the wrap names.
pub(crate) fn unwrap(
    dir: &Path,
    wrapped: &Wrapped,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let key = load(dir, wrapped.root_version)?;
    let (nonce, sealed) = wrapped
        .bytes
        .split_at_checked(NONCE_BYTES)
        .ok_or(KeyError::Invalid)?;
    let nonce = Nonce::<Aes256Gcm>::try_from(nonce).map_err(|_| KeyError::Invalid)?;
    cipher(&key)?
        .decrypt(&nonce, Payload { msg: sealed, aad })
        .map(Zeroizing::new)
        .map_err(|_| KeyError::Invalid)
}
