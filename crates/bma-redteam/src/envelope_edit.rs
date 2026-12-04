//! What the app can do to an envelope it stores: rewrite the authenticated data the envelope
//! carries in clear (hosts, ports, version, gates), keep the ciphertext, and send it on.
//!
//! The layout is `bma_vault::managed::envelope`'s: a fixed prefix, the header length (u32 big
//! endian), the header (the AAD's JSON), then nonce, ciphertext and tag. The rewritten header is
//! valid JSON with sorted keys, so it parses: what refuses it must be the authentication.

// Test support compiled as a library module: it panics on a broken fixture, as a test does.
#![allow(clippy::expect_used, clippy::panic)]

use bma_vault::managed::envelope::PREFIX_LEN;
use serde_json::Value;

/// `envelope` with its clear header passed through `edit`, the ciphertext untouched.
///
/// # Panics
///
/// When `envelope` is not an envelope the sidecar sealed.
#[must_use]
pub fn with_aad(envelope: &[u8], edit: impl FnOnce(&mut Value)) -> Vec<u8> {
    let (fixed, rest) = envelope.split_at(PREFIX_LEN - 4);
    let (length, rest) = rest.split_at(4);
    let length = u32::from_be_bytes(length.try_into().expect("four bytes"));
    let (header, sealed) = rest.split_at(usize::try_from(length).expect("a header length"));
    let mut aad: Value = serde_json::from_slice(header).expect("the header is JSON");
    edit(&mut aad);
    let header = serde_json::to_vec(&aad).expect("JSON");
    let length = u32::try_from(header.len()).expect("a short header");
    [fixed, &length.to_be_bytes(), &header, sealed].concat()
}

/// The clear header of `envelope`, as JSON.
///
/// # Panics
///
/// When `envelope` is not an envelope the sidecar sealed.
#[must_use]
pub fn aad_of(envelope: &[u8]) -> Value {
    let mut seen = Value::Null;
    let _ = with_aad(envelope, |aad| seen = aad.clone());
    seen
}
