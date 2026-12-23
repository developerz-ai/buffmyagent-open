//! A secret, a body and split points, through the streaming redactor (104/05, step 5).
//!
//! Input: one byte for the secret's length (8 to 71), the secret, one byte for the number of
//! cuts, one byte per cut, then the body. Asserts the property of `prop_redact.rs`: no encoding
//! of the secret comes out (raw, base64, base64url with and without padding, percent-encoded,
//! lower and upper hex), and the output is the same whatever the chunking: what scrubbing the
//! whole body at once gives. (A body without the secret can still lose bytes: the redactor also
//! scrubs the base64 characters a secret fixes inside a longer encoded text, which a random
//! body holds now and then.)

#![no_main]

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use bma_broker::{Needles, REDACTED, Redactor, SecretBytes};
use libfuzzer_sys::fuzz_target;

fn percent(value: &[u8], upper: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for &b in value {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b);
        } else if upper {
            out.extend_from_slice(format!("%{b:02X}").as_bytes());
        } else {
            out.extend_from_slice(format!("%{b:02x}").as_bytes());
        }
    }
    out
}

fn encodings(secret: &[u8]) -> Vec<Vec<u8>> {
    vec![
        secret.to_vec(),
        STANDARD.encode(secret).into_bytes(),
        STANDARD_NO_PAD.encode(secret).into_bytes(),
        URL_SAFE.encode(secret).into_bytes(),
        URL_SAFE_NO_PAD.encode(secret).into_bytes(),
        percent(secret, false),
        percent(secret, true),
        hex::encode(secret).into_bytes(),
        hex::encode_upper(secret).into_bytes(),
    ]
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// What came out besides the placeholders. A secret may be a word of the placeholder itself
/// (`redacted`): that text is the redactor's own, not a leak of the body.
fn besides_placeholders(mut out: &[u8]) -> Vec<&[u8]> {
    let mut pieces = Vec::new();
    while let Some(at) = out
        .windows(REDACTED.len())
        .position(|window| window == REDACTED)
    {
        pieces.push(&out[..at]);
        out = &out[at + REDACTED.len()..];
    }
    pieces.push(out);
    pieces
}

fuzz_target!(|data: &[u8]| {
    let Some((&len, rest)) = data.split_first() else {
        return;
    };
    let len = 8 + usize::from(len % 64);
    let Some((secret, rest)) = rest.split_at_checked(len) else {
        return;
    };
    // `[redacted]` could complete a raw needle that holds a bracket: not a leak of the input.
    if secret.contains(&b'[') || secret.contains(&b']') {
        return;
    }
    let Some((&count, rest)) = rest.split_first() else {
        return;
    };
    let Some((cuts, body)) = rest.split_at_checked(usize::from(count % 16)) else {
        return;
    };
    let (needles, _) = Needles::build(&[&SecretBytes::new(secret.to_vec())], &[]).expect("needles");
    let (whole, _) = needles.scrub(body);
    let mut redactor = Redactor::new(needles);
    let mut cuts: Vec<usize> = cuts
        .iter()
        .map(|&c| usize::from(c) * body.len() / 255)
        .collect();
    cuts.sort_unstable();
    let mut out = Vec::new();
    let mut from = 0;
    for cut in cuts.into_iter().chain([body.len()]) {
        out.extend_from_slice(&redactor.push(&body[from..cut]));
        from = cut;
    }
    out.extend_from_slice(&redactor.finish());
    let pieces = besides_placeholders(&out);
    for form in encodings(secret) {
        let leaked = pieces.iter().any(|piece| contains(piece, &form));
        assert!(!leaked, "an encoding of the secret came out");
    }
    assert_eq!(out, whole, "the chunking changed the output");
});
