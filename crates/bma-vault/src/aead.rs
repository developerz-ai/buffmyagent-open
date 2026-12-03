//! AES-256-GCM, the one content cipher of the format. Every failure is
//! `X_SECRET_DECRYPT_FAILED` on the way in and `X_SECRET_VALUE_INVALID` on the way out.

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Nonce, Payload};
use bma_types::Code;
use zeroize::Zeroizing;

/// Encrypts `msg` under a 32-byte key and a 12-byte nonce, binding `aad`.
pub(crate) fn seal(key: &[u8], nonce: &[u8], aad: &[u8], msg: &[u8]) -> Result<Vec<u8>, Code> {
    let nonce = Nonce::<Aes256Gcm>::try_from(nonce).map_err(|_| Code::SecretValueInvalid)?;
    Aes256Gcm::new_from_slice(key)
        .map_err(|_| Code::SecretValueInvalid)?
        .encrypt(&nonce, Payload { msg, aad })
        .map_err(|_| Code::SecretValueInvalid)
}

/// Decrypts and authenticates.
pub(crate) fn open(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    msg: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Code> {
    let nonce = Nonce::<Aes256Gcm>::try_from(nonce).map_err(|_| Code::SecretDecryptFailed)?;
    Aes256Gcm::new_from_slice(key)
        .map_err(|_| Code::SecretDecryptFailed)?
        .decrypt(&nonce, Payload { msg, aad })
        .map(Zeroizing::new)
        .map_err(|_| Code::SecretDecryptFailed)
}
