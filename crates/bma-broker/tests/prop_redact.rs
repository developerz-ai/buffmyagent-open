//! Properties of the streaming redactor (104/18): for any body, any secret of 8 or more bytes and
//! any chunking, no encoding of the secret comes out; a body without the secret comes out as is.
//!
//! The encodings are listed here from slice 05, step 5 (raw, base64, base64url with and without
//! padding, percent-encoded, lower and upper hex) and from `spellings/` (every byte escaped, and
//! the JSON strings a serializer writes), not taken from `redact.rs`.

#![cfg(test)]

mod spellings;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use bma_broker::{Needles, REDACTED, Redactor, SecretBytes};
use proptest::prelude::*;
use proptest::test_runner::FileFailurePersistence;

fn percent(value: &[u8], upper: bool) -> Vec<u8> {
    value
        .iter()
        .flat_map(|&b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => vec![b],
            _ if upper => format!("%{b:02X}").into_bytes(),
            _ => format!("%{b:02x}").into_bytes(),
        })
        .collect()
}

fn encodings(secret: &[u8]) -> Vec<Vec<u8>> {
    let mut forms = vec![
        secret.to_vec(),
        STANDARD.encode(secret).into_bytes(),
        STANDARD_NO_PAD.encode(secret).into_bytes(),
        URL_SAFE.encode(secret).into_bytes(),
        URL_SAFE_NO_PAD.encode(secret).into_bytes(),
        percent(secret, false),
        percent(secret, true),
        hex::encode(secret).into_bytes(),
        hex::encode_upper(secret).into_bytes(),
    ];
    forms.extend(spellings::escaped(secret));
    forms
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

/// Pushes `body` cut at `cuts` (offsets into it, any order) through a redactor over `secret`.
fn redact(secret: &[u8], body: &[u8], cuts: &[usize]) -> (Vec<u8>, u64) {
    let (needles, _) = Needles::build(&[&SecretBytes::new(secret.to_vec())], &[]).unwrap();
    let mut redactor = Redactor::new(needles);
    let mut cuts: Vec<usize> = cuts.iter().map(|cut| cut % (body.len() + 1)).collect();
    cuts.sort_unstable();
    let mut out = Vec::new();
    let mut from = 0;
    for cut in cuts.into_iter().chain([body.len()]) {
        out.extend_from_slice(&redactor.push(&body[from..cut]));
        from = cut;
    }
    out.extend_from_slice(&redactor.finish());
    (out, redactor.count())
}

/// A secret of 8 to 64 bytes. `[` and `]` are left out: `[redacted]` itself could then complete
/// a raw needle with the bytes after a replaced one, which is not a leak of the input.
fn secret() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        prop::collection::vec(any::<u8>(), 8..=64),
        "[A-Za-z0-9_-]{8,48}".prop_map(String::into_bytes),
        // Text a JSON serializer has something to escape in.
        "[A-Za-z0-9<>&='\"/\\\\ é\u{2028}\n+-]{8,32}".prop_map(String::into_bytes),
    ]
    .prop_filter("no brackets", |s| !s.contains(&b'[') && !s.contains(&b']'))
}

/// Random bytes with encodings of the secret dropped in at random places.
fn body_with(secret: Vec<u8>) -> impl Strategy<Value = (Vec<u8>, Vec<u8>)> {
    let forms = encodings(&secret);
    let piece = prop_oneof![
        prop::collection::vec(any::<u8>(), 0..24),
        prop::sample::select(forms),
    ];
    prop::collection::vec(piece, 1..8).prop_map(move |pieces| (secret.clone(), pieces.concat()))
}

proptest! {
    // Failing seeds are kept beside this file and replayed first (cargo runs a test in its
    // package's directory).
    #![proptest_config(ProptestConfig {
        failure_persistence: Some(Box::new(FileFailurePersistence::Direct("tests/prop_redact.proptest-regressions"))),
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_redact_no_encoding_survives_any_chunking(
        (secret, body) in secret().prop_flat_map(body_with),
        cuts in prop::collection::vec(any::<usize>(), 0..12),
    ) {
        let (out, count) = redact(&secret, &body, &cuts);
        let pieces = besides_placeholders(&out);
        for form in encodings(&secret) {
            prop_assert!(!pieces.iter().any(|piece| contains(piece, &form)), "an encoding survived");
        }
        let present = encodings(&secret).iter().any(|form| contains(&body, form));
        prop_assert_eq!(count > 0, present);
    }

    #[test]
    fn prop_redact_the_chunking_never_changes_the_output(
        (secret, body) in secret().prop_flat_map(body_with),
        cuts in prop::collection::vec(any::<usize>(), 0..12),
    ) {
        let (needles, _) = Needles::build(&[&SecretBytes::new(secret.clone())], &[]).unwrap();
        let (whole, count) = needles.scrub(&body);
        prop_assert_eq!(redact(&secret, &body, &cuts), (whole, count));
    }

    #[test]
    fn prop_redact_a_body_without_the_secret_is_unchanged(
        secret in secret(),
        body in prop::collection::vec(any::<u8>(), 0..512),
        cuts in prop::collection::vec(any::<usize>(), 0..12),
    ) {
        prop_assume!(encodings(&secret).iter().all(|form| !contains(&body, form)));
        let (out, count) = redact(&secret, &body, &cuts);
        prop_assert_eq!(count, 0);
        prop_assert_eq!(out, body);
    }
}

/// The shrunk case that caught the seeded per-chunk redaction (104/18, "Tests to add"), and a
/// readable one: the secret split across two chunks at every offset.
#[test]
fn prop_redact_regression_secret_split_across_chunks() {
    let shrunk = (
        vec![0, 0, 0, 0, 94, 1, 229, 11],
        vec![
            0, 0, 0, 0, 0, 0, 17, 110, 12, 15, 133, 129, 52, 133, 97, 132, 146, 65, 65, 65, 65, 65,
            70, 52, 66, 53, 81, 115,
        ],
    );
    let readable = b"not-a-real-token".to_vec();
    let readable = (
        readable.clone(),
        [b"key=".as_slice(), &readable, b";"].concat(),
    );
    for (secret, body) in [shrunk, readable] {
        for cut in 0..=body.len() {
            let (out, _) = redact(&secret, &body, &[cut]);
            for form in encodings(&secret) {
                assert!(!contains(&out, &form), "cut at {cut}");
            }
        }
    }
}

/// The `redact_stream` fuzz target's first find (corpus `embedded-base64-in-body`): a body with
/// no listed encoding of the secret, but the base64 characters the secret fixes inside a longer
/// encoded text (`AAAAAF4B5Q`). Those are scrubbed by design (slice 05: a secret inside
/// `Bearer …` or JSON is encoded with its neighbours), and the same whatever the chunking.
#[test]
fn prop_redact_regression_embedded_base64_is_scrubbed_in_any_chunking() {
    let secret = vec![0, 0, 0, 0, 94, 1, 229, 11];
    let body = b"\x11n\x0c\x0f\x85\x81AAAAAF4B5Q\xae\xaes".to_vec();
    let (needles, _) = Needles::build(&[&SecretBytes::new(secret.clone())], &[]).unwrap();
    let (whole, count) = needles.scrub(&body);
    assert_eq!(count, 1);
    for cut in 0..=body.len() {
        assert_eq!(
            redact(&secret, &body, &[cut]),
            (whole.clone(), 1),
            "cut at {cut}"
        );
    }
}

/// The `redact_stream` fuzz target's find of 2026-12-12 (corpus `secret-is-the-placeholder-word`):
/// the secret `redacted`. Every one of the body's is replaced; the word that is left is the
/// placeholder's own, so the oracle reads what is outside the placeholders.
#[test]
fn prop_redact_regression_a_secret_that_is_the_placeholder_word() {
    let body = b"key=redacted; [redacted] redacte".as_slice();
    for cut in 0..=body.len() {
        let (out, count) = redact(b"redacted", body, &[cut]);
        assert_eq!(
            (String::from_utf8(out.clone()).unwrap(), count),
            ("key=[redacted]; [[redacted]] redacte".to_owned(), 2),
            "cut at {cut}"
        );
        assert_eq!(
            besides_placeholders(&out),
            [b"key=".as_slice(), b"; [", b"] redacte"],
        );
    }
}
