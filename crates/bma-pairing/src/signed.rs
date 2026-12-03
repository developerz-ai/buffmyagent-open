//! Signed REST calls (`105/04` step 6): `enrol-poll`, `enrol-confirm`, `enrol-deny`, `token-mint`
//! and a helper's `secrets.putVersion` carry
//!
//! `X-BMA-Signature: v1;key=<64 hex>;ts=<unix seconds>;nonce=<22 base64url>;sig=<base64url DER>`
//!
//! where `sig` is ECDSA P-256 by the identity key over the JCS of
//! `{ method, path, body_sha256, ts, nonce }`, and `key` is SHA-256 of the identity key's SPKI.
//! The server accepts a 120 s window and remembers nonces for it.

use bma_approval::encoding::{b64u, b64u_decode, jcs, sha256_hex};
use bma_approval::sig::{key_id, verify_p256};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::EncodePublicKey;
use serde::Serialize;
use zeroize::Zeroizing;

/// The header name.
pub const HEADER: &str = "X-BMA-Signature";
/// How far `ts` may be from the server's clock.
pub const WINDOW_SECONDS: u64 = 120;

/// The helper's identity key. Its bytes never print.
pub struct IdentityKey(SigningKey);

impl std::fmt::Debug for IdentityKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IdentityKey(..)")
    }
}

impl IdentityKey {
    /// A new key from the system's random source.
    ///
    /// # Errors
    ///
    /// The random source failed.
    pub fn generate() -> Result<Self, getrandom::Error> {
        loop {
            let mut bytes = Zeroizing::new([0_u8; 32]);
            getrandom::fill(bytes.as_mut())?;
            if let Ok(key) = SigningKey::from_slice(bytes.as_ref()) {
                return Ok(Self(key));
            }
        }
    }

    /// The key from its 32 scalar bytes, as the keystore returns them.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; 32]) -> Option<Self> {
        SigningKey::from_slice(bytes).ok().map(Self)
    }

    /// SPKI DER of the public key.
    #[must_use]
    pub fn spki(&self) -> Vec<u8> {
        self.0
            .verifying_key()
            .to_public_key_der()
            .map(|der| der.into_vec())
            .unwrap_or_default()
    }

    /// SHA-256 hex of [`IdentityKey::spki`].
    #[must_use]
    pub fn id(&self) -> String {
        key_id(&self.spki())
    }

    /// A DER signature over `message`.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signature: Signature = self.0.sign(message);
        signature.to_der().as_bytes().to_vec()
    }
}

#[derive(Serialize)]
struct Signed<'a> {
    method: &'a str,
    path: &'a str,
    body_sha256: String,
    ts: u64,
    nonce: &'a str,
}

/// The bytes a call's signature covers.
#[must_use]
pub fn signed_bytes(method: &str, path: &str, body: &[u8], ts: u64, nonce: &str) -> Vec<u8> {
    let value = Signed {
        method,
        path,
        body_sha256: sha256_hex(body),
        ts,
        nonce,
    };
    jcs(&value).unwrap_or_default()
}

/// The header value for one call. `nonce16` comes from the caller's random source.
#[must_use]
pub fn header(
    key: &IdentityKey,
    method: &str,
    path: &str,
    body: &[u8],
    ts: u64,
    nonce16: &[u8; 16],
) -> String {
    let nonce = b64u(nonce16);
    let sig = key.sign(&signed_bytes(method, path, body, ts, &nonce));
    format!(
        "v1;key={};ts={ts};nonce={nonce};sig={}",
        key.id(),
        b64u(&sig)
    )
}

/// A parsed header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parsed {
    /// The key id.
    pub key: String,
    /// Unix seconds.
    pub ts: u64,
    /// 22 base64url characters.
    pub nonce: String,
    /// DER.
    pub sig: Vec<u8>,
}

/// Reads a header value. Members in the fixed order, nothing else.
#[must_use]
pub fn parse(value: &str) -> Option<Parsed> {
    let mut parts = value.split(';');
    if parts.next()? != "v1" {
        return None;
    }
    let mut member = |name: &str| {
        parts
            .next()?
            .strip_prefix(name)?
            .strip_prefix('=')
            .map(str::to_owned)
    };
    let key = member("key")?;
    let ts_text = member("ts")?;
    let one_spelling = !ts_text.is_empty()
        && ts_text.bytes().all(|b| b.is_ascii_digit())
        && (ts_text == "0" || !ts_text.starts_with('0'));
    let ts = ts_text.parse().ok().filter(|_| one_spelling)?;
    let nonce = member("nonce")?;
    let sig = b64u_decode(&member("sig")?)?;
    let nonce_ok = b64u_decode(&nonce).is_some_and(|bytes| bytes.len() == 16);
    let key_ok = key.len() == 64
        && key
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    (parts.next().is_none() && nonce_ok && key_ok).then_some(Parsed {
        key,
        ts,
        nonce,
        sig,
    })
}

/// `true` when `value` is a valid signature by `spki` over this call, inside the window at `now`.
/// Nonce memory is the server's.
#[must_use]
pub fn verify(spki: &[u8], method: &str, path: &str, body: &[u8], value: &str, now: u64) -> bool {
    let Some(parsed) = parse(value) else {
        return false;
    };
    parsed.key == key_id(spki)
        && parsed.ts.abs_diff(now) <= WINDOW_SECONDS
        && verify_p256(
            spki,
            &signed_bytes(method, path, body, parsed.ts, &parsed.nonce),
            &parsed.sig,
        )
}
