//! Bytes on the wire: base64url without padding, SHA-256 hex, and RFC 8785 text through
//! `bma-canon`'s one serializer (no second JCS here).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_canon::{canonicalize_to_bytes, parse_json_text};
use serde::Serialize;
use sha2::{Digest, Sha256};

/// Base64url without padding, strict: padding or a non-canonical tail is refused.
#[must_use]
pub fn b64u_decode(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text).ok()
}

/// Base64url without padding.
#[must_use]
pub fn b64u(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// SHA-256.
#[must_use]
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// SHA-256 as 64 lowercase hex characters.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&sha256(bytes))
}

/// Lowercase hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// The RFC 8785 bytes of a value, or `None` when it has no canonical form.
#[must_use]
pub fn jcs<T: Serialize>(value: &T) -> Option<Vec<u8>> {
    let text = serde_json::to_string(value).ok()?;
    let json = parse_json_text(&text, "value").ok()?;
    canonicalize_to_bytes(&json, "value").ok()
}

/// `true` when `text` is already the RFC 8785 form of itself: a signed statement is verified
/// over the exact bytes it arrived as, so it must have one spelling.
#[must_use]
pub fn is_canonical(text: &str) -> bool {
    parse_json_text(text, "statement")
        .ok()
        .and_then(|json| canonicalize_to_bytes(&json, "statement").ok())
        .is_some_and(|bytes| bytes == text.as_bytes())
}
