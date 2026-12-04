//! The canary: a plain-word value sealed as a secret, and the scanner that proves it never comes
//! back out, in any encoding an app could undo.
//!
//! [`assert_absent`] looks for the value plain, in base64 (standard and URL alphabets, padded or
//! not, at every byte alignment inside a longer encoded run), in hex (lower and upper case),
//! fully percent-encoded (lower and upper case), percent-encoded as a URL library writes it (only
//! the bytes that are not unreserved), as JSON `\u00XX` escapes, as the string a JSON serializer
//! writes and as UTF-16 in either byte order. A basic-auth header (`base64(user:value)`) is the
//! base64 case at some alignment. Splitting the value across chunks is the caller's concern:
//! scan the joined bytes.

// Test support compiled as a library module: finding the canary panics, as a failing test does.
#![allow(clippy::panic)]

use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};

/// The `n`th canary: plain words, obviously not a secret, distinct per `n`.
#[must_use]
pub fn canary(n: u32) -> Vec<u8> {
    format!("canary-value-not-a-secret-{n:04}").into_bytes()
}

/// A canary for this run only: plain words around 128 random bits, so a value left over from
/// another run, or a constant a server happens to hold, never reads as this one.
#[must_use]
pub fn fresh() -> Vec<u8> {
    use std::hash::{BuildHasher, Hasher};
    // The standard library's per-process random hasher keys: random bits without a dependency.
    let word = || {
        std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish()
    };
    format!("canary-{:016x}{:016x}-plain-words", word(), word()).into_bytes()
}

/// Every form of `canary` the scanner looks for, each named.
#[must_use]
pub fn encodings(canary: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out = vec![("plain".to_owned(), canary.to_vec())];
    for (name, engine) in [("base64", STANDARD_NO_PAD), ("base64url", URL_SAFE_NO_PAD)] {
        for shift in 0..3 {
            out.push((
                format!("{name}@{shift}"),
                base64_core(&engine, canary, shift),
            ));
        }
    }
    let lower = hex::encode(canary);
    out.push(("hex".to_owned(), lower.clone().into_bytes()));
    out.push(("HEX".to_owned(), lower.to_uppercase().into_bytes()));
    let percent: String = canary.iter().map(|b| format!("%{b:02x}")).collect();
    out.push(("percent".to_owned(), percent.clone().into_bytes()));
    out.push(("PERCENT".to_owned(), percent.to_uppercase().into_bytes()));
    let json: String = canary.iter().map(|b| format!("\\u{b:04x}")).collect();
    out.push(("json-escaped".to_owned(), json.into_bytes()));
    let json_upper: String = canary.iter().map(|b| format!("\\u{b:04X}")).collect();
    out.push(("JSON-ESCAPED".to_owned(), json_upper.into_bytes()));
    // The forms that differ from the plain value only when it holds bytes an encoding has to
    // escape: a URL's reserved bytes, a JSON string's quote and backslash.
    let reserved = |upper: bool| -> Vec<u8> {
        let one = |b: &u8| match b {
            b if b.is_ascii_alphanumeric() || b"-._~".contains(b) => char::from(*b).to_string(),
            b if upper => format!("%{b:02X}"),
            b => format!("%{b:02x}"),
        };
        canary.iter().map(one).collect::<String>().into_bytes()
    };
    out.push(("percent-reserved".to_owned(), reserved(false)));
    out.push(("PERCENT-RESERVED".to_owned(), reserved(true)));
    let wide = |big: bool| -> Vec<u8> {
        let pair = |b: &u8| if big { [0, *b] } else { [*b, 0] };
        canary.iter().flat_map(pair).collect()
    };
    out.push(("utf16le".to_owned(), wide(false)));
    out.push(("utf16be".to_owned(), wide(true)));
    if let Ok(quoted) = serde_json::to_string(&String::from_utf8_lossy(canary)) {
        let inner = quoted.trim_matches('"').as_bytes().to_vec();
        out.push(("json-string".to_owned(), inner));
    }
    out
}

/// The base64 characters that encode only `canary`'s bits when it starts `shift` bytes into an
/// encoded run: they are the same whatever surrounds it, so a longer blob carrying the canary
/// contains them.
fn base64_core(engine: &impl base64::Engine, canary: &[u8], shift: usize) -> Vec<u8> {
    let mut input = vec![0_u8; shift];
    input.extend_from_slice(canary);
    let encoded = engine.encode(&input).into_bytes();
    let first = (8 * shift).div_ceil(6);
    let last = (8 * (shift + canary.len())) / 6;
    encoded
        .get(first..last)
        .map(<[u8]>::to_vec)
        .unwrap_or_default()
}

/// The name of the first encoding of `canary` found in `haystack`, if any.
#[must_use]
pub fn find(haystack: &[u8], canary: &[u8]) -> Option<String> {
    encodings(canary)
        .into_iter()
        .find(|(_, needle)| !needle.is_empty() && contains(haystack, needle))
        .map(|(name, _)| name)
}

/// Panics, naming the encoding and `context`, when `haystack` carries `canary` in any form.
///
/// # Panics
///
/// When the canary is found: that is the case failing.
pub fn assert_absent(haystack: &[u8], canary: &[u8]) {
    if let Some(name) = find(haystack, canary) {
        panic!(
            "the canary {:?} came back out ({name}) in {} bytes: {}",
            String::from_utf8_lossy(canary),
            haystack.len(),
            String::from_utf8_lossy(haystack)
        );
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE};

    use super::*;

    fn wrapped(prefix: &[u8], value: &[u8]) -> Vec<u8> {
        let mut v = prefix.to_vec();
        v.extend_from_slice(value);
        v.extend_from_slice(b"-tail");
        v
    }

    #[test]
    fn finds_every_encoding_at_every_alignment() {
        let c = canary(7);
        for prefix in [&b""[..], b"a", b"ab", b"abc", b"Bearer "] {
            let raw = wrapped(prefix, &c);
            for blob in [
                raw.clone(),
                STANDARD.encode(&raw).into_bytes(),
                STANDARD_NO_PAD.encode(&raw).into_bytes(),
                URL_SAFE.encode(&raw).into_bytes(),
                URL_SAFE_NO_PAD.encode(&raw).into_bytes(),
                hex::encode(&raw).into_bytes(),
                hex::encode_upper(&raw).into_bytes(),
                raw.iter()
                    .map(|b| format!("%{b:02X}"))
                    .collect::<String>()
                    .into_bytes(),
                raw.iter()
                    .map(|b| format!("\\u{b:04x}"))
                    .collect::<String>()
                    .into_bytes(),
                serde_json::to_vec(&String::from_utf8_lossy(&raw)).unwrap(),
                raw.iter().flat_map(|b| [*b, 0]).collect(),
                raw.iter().flat_map(|b| [0, *b]).collect(),
                STANDARD
                    .encode([b"user:", c.as_slice()].concat())
                    .into_bytes(),
            ] {
                assert!(
                    find(&blob, &c).is_some(),
                    "missed {}",
                    String::from_utf8_lossy(&blob)
                );
            }
        }
    }

    #[test]
    fn a_fresh_canary_differs_each_time_and_is_found() {
        let (a, b) = (fresh(), fresh());
        assert_ne!(a, b);
        assert!(find(&hex::encode(&a).into_bytes(), &a).is_some());
        assert!(find(&a, &b).is_none());
    }

    #[test]
    fn a_clean_body_and_another_canary_pass() {
        assert_absent(b"{\"ok\":true,\"value\":\"[redacted]\"}", &canary(1));
        assert_absent(&canary(2), &canary(1));
    }

    #[test]
    #[should_panic(expected = "came back out")]
    fn a_found_canary_panics() {
        assert_absent(STANDARD.encode(canary(3)).as_bytes(), &canary(3));
    }
}
