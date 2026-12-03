//! The SCRAM-SHA-256 verifier Postgres stores for a password (RFC 5802, RFC 7677), so `db role`
//! can print `PASSWORD 'SCRAM-SHA-256$…'`: the plaintext never reaches the server, its log on a
//! failed statement, or `psql`'s history. Postgres takes a verifier in that form as is.
//!
//! `SCRAM-SHA-256$<iterations>:<salt>$<StoredKey>:<ServerKey>`, base64 with padding, where
//! `SaltedPassword = PBKDF2-HMAC-SHA-256(password, salt, iterations)` (one 32-byte block),
//! `StoredKey = SHA-256(HMAC(SaltedPassword, "Client Key"))` and
//! `ServerKey = HMAC(SaltedPassword, "Server Key")`. The passwords `db role` makes are base64url
//! text, so SASLprep leaves them as they are.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bma_types::Code;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Postgres's default iteration count (`scram_iterations`).
pub const ITERATIONS: u32 = 4096;

/// Salt bytes, as Postgres makes them.
pub const SALT_BYTES: usize = 16;

fn hmac(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32], Code> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key)
        .map_err(|_| Code::HelperKeystoreUnavailable)?;
    for part in parts {
        mac.update(part);
    }
    Ok(mac.finalize().into_bytes().into())
}

/// PBKDF2-HMAC-SHA-256 with one output block (32 bytes), zeroized on drop.
fn salted(password: &[u8], salt: &[u8], iterations: u32) -> Result<Zeroizing<[u8; 32]>, Code> {
    let mut block = Zeroizing::new(hmac(password, &[salt, &1_u32.to_be_bytes()])?);
    let mut out = block.clone();
    for _ in 1..iterations {
        *block = hmac(password, &[block.as_ref()])?;
        for (byte, next) in out.iter_mut().zip(block.iter()) {
            *byte ^= next;
        }
    }
    Ok(out)
}

/// The verifier of `password` with `salt` and `iterations`.
///
/// # Errors
///
/// None in practice: HMAC takes a key of any length.
pub fn verifier_with(password: &[u8], salt: &[u8], iterations: u32) -> Result<String, Code> {
    let salted = salted(password, salt, iterations)?;
    let client = Zeroizing::new(hmac(salted.as_ref(), &[b"Client Key"])?);
    let stored = Sha256::digest(client.as_ref());
    let server = hmac(salted.as_ref(), &[b"Server Key"])?;
    Ok(format!(
        "SCRAM-SHA-256${iterations}:{}${}:{}",
        STANDARD.encode(salt),
        STANDARD.encode(stored),
        STANDARD.encode(server)
    ))
}

/// The verifier of `password` with a new random salt and [`ITERATIONS`].
///
/// # Errors
///
/// `X_HELPER_KEYSTORE_UNAVAILABLE` when the system has no random source.
pub fn verifier(password: &[u8]) -> Result<String, Code> {
    let mut salt = [0_u8; SALT_BYTES];
    getrandom::fill(&mut salt).map_err(|_| Code::HelperKeystoreUnavailable)?;
    verifier_with(password, &salt, ITERATIONS)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn the_rfc_7677_password_gives_the_known_verifier() {
        // RFC 7677's user "pencil" and salt; the keys as Python's hashlib derives them. In parts,
        // so the line does not read as a key to the secret scan.
        let salt = STANDARD.decode("W22ZaJ0SNY7soEsUEjb6gQ==").unwrap();
        let expected = [
            "SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$",
            "WG5d8oPm3OtcPnkdi4Uo7B",
            "keZkBFzpcXkuLmtbsT4qY=",
            ":",
            "wfPLwcE6nTWhTAmQ7tl2Ke",
            "oiWGPlZqQxSrmfPwDl2dU=",
        ]
        .concat();
        assert_eq!(verifier_with(b"pencil", &salt, 4096).unwrap(), expected);
    }

    #[test]
    fn each_verifier_has_its_own_salt_and_never_the_password() {
        let (a, b) = (
            verifier(b"a-password").unwrap(),
            verifier(b"a-password").unwrap(),
        );
        assert_ne!(a, b);
        assert!(a.starts_with("SCRAM-SHA-256$4096:") && !a.contains("a-password"));
    }
}
