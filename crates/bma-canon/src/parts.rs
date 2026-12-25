//! The two digests a canonical request carries: `headers_sha256` and the HTTP `body_sha256`.
//! The SQL and MCP bodies are in [`crate::sql_body`] and [`crate::mcp_args`].

use std::fmt;

use sha2::{Digest, Sha256};

use crate::fault::{Fault, refuse};
use crate::jcs::{Json, canonicalize_to_bytes};

/// SHA-256 of some bytes as 64 lowercase hex characters, the spelling a request carries.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Sha256Hex(String);

impl Sha256Hex {
    /// The digest of `bytes`.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self(to_hex(&sha256(bytes)))
    }

    /// The 64 lowercase hex characters.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The 64 lowercase hex characters, owned.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

impl fmt::Display for Sha256Hex {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// SHA-256 of `bytes`.
pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Lowercase hex of `bytes`.
pub(crate) fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0xf)]));
    }
    out
}

/// Never part of the digest: the transport sets them, or they carry a credential the broker
/// injects after the request was approved. Every name that starts with `proxy-` is excluded too.
/// Injected credentials under any other name are left out by the caller, the only one that
/// knows them.
pub const EXCLUDED_HEADERS: [&str; 8] = [
    "host",
    "content-length",
    "connection",
    "transfer-encoding",
    "user-agent",
    "accept-encoding",
    "authorization",
    "cookie",
];

/// Whether a lowercase header name is left out of `headers_sha256`.
#[must_use]
pub fn is_excluded_header(name: &str) -> bool {
    EXCLUDED_HEADERS.contains(&name) || name.starts_with("proxy-")
}

/// An RFC 9110 token character.
fn token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+.^_`|~-".contains(&byte)
}

/// The pairs that are hashed: only headers the caller set, names lowercase, values trimmed of
/// spaces and tabs, stable-sorted by name only. A repeated name keeps its values in the order
/// the caller set them, because that order has meaning to the receiver.
///
/// # Errors
///
/// A name that is not a token, or a value with a CR or a LF.
pub fn canonical_headers(headers: &[(&str, &str)]) -> Result<Vec<(String, String)>, Fault> {
    let mut kept = Vec::with_capacity(headers.len());
    for (raw_name, raw_value) in headers {
        // Before lowercasing, which takes some non-ASCII letters to ASCII ones.
        if raw_name.is_empty() || !raw_name.bytes().all(token_byte) {
            return refuse("headers", "header name is not a token");
        }
        if raw_value.contains(['\r', '\n']) {
            return refuse("headers", "header value contains CR or LF");
        }
        let name = raw_name.to_ascii_lowercase();
        if !is_excluded_header(&name) {
            let value = raw_value.trim_matches([' ', '\t']).to_owned();
            kept.push((name, value));
        }
    }
    kept.sort_by(|(left, _), (right, _)| left.cmp(right));
    Ok(kept)
}

/// `headers_sha256`: SHA-256 of the JCS of the canonical pairs. No headers, and every SQL
/// request, hash the canonical form of `[]`.
///
/// # Errors
///
/// As [`canonical_headers`].
pub fn headers_sha256(headers: &[(&str, &str)]) -> Result<Sha256Hex, Fault> {
    let pairs = canonical_headers(headers)?
        .into_iter()
        .map(|(name, value)| Json::Array(vec![Json::String(name), Json::String(value)]))
        .collect();
    Ok(Sha256Hex::of(&canonicalize_to_bytes(
        &Json::Array(pairs),
        "headers",
    )?))
}

/// `body_sha256` of an HTTP request: the exact body bytes. No body is zero bytes.
#[must_use]
pub fn body_sha256(body: &[u8]) -> Sha256Hex {
    Sha256Hex::of(body)
}
