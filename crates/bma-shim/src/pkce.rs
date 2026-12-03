//! One sign-in attempt's secrets (PKCE verifier, `state`), the random source they come from, and
//! the form encoding of the token endpoint's bodies.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_types::Code;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// One sign-in attempt: the PKCE verifier and the `state`, both random, both used once.
pub struct Attempt {
    pub(crate) verifier: Zeroizing<String>,
    /// Echoed by the callback; anything else is refused.
    pub state: String,
}

impl Attempt {
    /// A fresh attempt: 32 random bytes of verifier, 16 of state.
    pub fn new() -> Result<Self, Code> {
        Ok(Self {
            verifier: Zeroizing::new(URL_SAFE_NO_PAD.encode(random::<32>()?)),
            state: URL_SAFE_NO_PAD.encode(random::<16>()?),
        })
    }

    /// `BASE64URL(SHA256(verifier))`.
    #[must_use]
    pub fn challenge(&self) -> String {
        URL_SAFE_NO_PAD.encode(Sha256::digest(self.verifier.as_bytes()))
    }
}

/// `N` bytes from the TLS provider's random source: the same one rustls draws its keys from.
pub fn random<const N: usize>() -> Result<[u8; N], Code> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let mut bytes = [0u8; N];
    provider
        .secure_random
        .fill(&mut bytes)
        .map_err(|_| Code::HelperSignInFailed)?;
    Ok(bytes)
}

/// `application/x-www-form-urlencoded`: unreserved bytes as they are, every other byte as `%XX`.
#[must_use]
pub fn form(pairs: &[(&str, &str)]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::new());
    for (at, (name, value)) in pairs.iter().enumerate() {
        if at > 0 {
            out.push('&');
        }
        encode_into(&mut out, name);
        out.push('=');
        encode_into(&mut out, value);
    }
    out
}

fn encode_into(out: &mut String, text: &str) {
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
}
