//! `looks_like_known_key`: each documented format is found, with its offsets and never its text;
//! everything else, including strings that merely look a bit like keys, runs.
//!
//! Every positive input is assembled at run time from short pieces and plain filler, so the
//! repository's secret scanner never sees a key-shaped literal.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_broker::placeholder::{KnownKey, looks_like_known_key};

fn join(pieces: &[&str]) -> String {
    pieces.concat()
}

fn fill(alphabet: &str, len: usize) -> String {
    alphabet.chars().cycle().take(len).collect()
}

fn positives() -> Vec<(&'static str, bool, String)> {
    let upper = "ABCDEFGHJKLMNPQRSTUVWXYZ234567";
    let mixed = "abcDEF123xyzQRS789";
    vec![
        (
            "aws_access_key_id",
            false,
            join(&["AK", "IA", &fill(upper, 16)]),
        ),
        (
            "aws_access_key_id",
            false,
            join(&["AS", "IA", &fill(upper, 16)]),
        ),
        ("github_token", false, join(&["gh", "p_", &fill(mixed, 36)])),
        ("github_token", false, join(&["gh", "s_", &fill(mixed, 36)])),
        (
            "github_token",
            false,
            join(&["github", "_pat_", &fill("abc_DEF_123", 82)]),
        ),
        (
            "slack_token",
            false,
            join(&["xo", "xb-", &fill("1234-abcd", 40)]),
        ),
        (
            "stripe_key",
            false,
            join(&["sk", "_live_", &fill(mixed, 24)]),
        ),
        (
            "stripe_key",
            true,
            join(&["sk", "_test_", &fill(mixed, 24)]),
        ),
        (
            "stripe_key",
            true,
            join(&["rk", "_test_", &fill(mixed, 24)]),
        ),
        (
            "openai_key",
            false,
            join(&["sk", "-proj-", &fill("abc_DEF-123", 60)]),
        ),
        ("openai_key", false, join(&["sk", "-", &fill(mixed, 48)])),
        (
            "anthropic_key",
            false,
            join(&["sk", "-ant-", "api03-", &fill("abc_DEF-123", 80)]),
        ),
        (
            "google_api_key",
            false,
            join(&["AI", "za", &fill("abc_DEF-123", 35)]),
        ),
        (
            "sendgrid_key",
            false,
            join(&["S", "G.", &fill(mixed, 22), ".", &fill("abc-DEF_123", 43)]),
        ),
        (
            "twilio_api_key",
            false,
            join(&["S", "K", &fill("0123456789abcdef", 32)]),
        ),
        ("npm_token", false, join(&["np", "m_", &fill(mixed, 36)])),
        (
            "private_key_pem",
            false,
            join(&["-----BEGIN ", "RSA ", "PRIVATE", " KEY-----\nabc"]),
        ),
        (
            "private_key_pem",
            false,
            join(&["-----BEGIN ", "OPENSSH ", "PRIVATE", " KEY-----"]),
        ),
        (
            "private_key_pem",
            false,
            join(&["-----BEGIN ", "PRIVATE", " KEY-----"]),
        ),
    ]
}

#[test]
fn each_documented_format_is_found_with_its_offsets() {
    for (name, test, key) in positives() {
        let text = format!("the value is \"{key}\", please use it");
        let found = looks_like_known_key(text.as_bytes()).unwrap_or_else(|| panic!("{name}"));
        assert_eq!((found.name, found.test), (name, test), "{name}");
        assert_eq!(found.start, 14, "{name}");
        if name != "private_key_pem" {
            assert_eq!(&text[found.start..found.end], key, "{name}");
        }
        // At the very start and end of the input too.
        assert!(looks_like_known_key(key.as_bytes()).is_some(), "{name}");
    }
}

#[test]
fn the_result_carries_no_text() {
    let key = join(&["gh", "p_", &fill("abcDEF123", 36)]);
    let found = looks_like_known_key(key.as_bytes()).unwrap();
    assert_eq!(
        found,
        KnownKey {
            name: "github_token",
            test: false,
            start: 0,
            end: 40
        }
    );
    assert!(!format!("{found:?}").contains("abcDEF"));
}

#[test]
fn a_key_glued_to_other_token_characters_is_not_a_match() {
    let classic = join(&["gh", "p_", &fill("abcDEF123", 36)]);
    for text in [
        format!("x{classic}"),
        format!("{classic}x"),
        format!("{classic}_"),
        join(&["gh", "p_", &fill("abcDEF123", 35)]),
        join(&["AK", "IA", &fill("ABC234", 15)]),
        join(&["AK", "IA", &fill("abc234", 16)]),
        join(&["sk", "-", &fill("abc123", 47)]),
        join(&["S", "K", &fill("0123456789ABCDEF", 32)]),
    ] {
        assert_eq!(looks_like_known_key(text.as_bytes()), None, "{text}");
    }
}

/// Deterministic bytes: a 64-bit LCG, enough to make base64 that looks random.
fn noise(len: usize) -> Vec<u8> {
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    (0..len)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 56) as u8
        })
        .collect()
}

#[test]
fn ordinary_text_runs() {
    use base64::Engine;
    let random = base64::engine::general_purpose::STANDARD.encode(noise(4096));
    let cases = [
        "a skeleton key opens the skeleton door".to_owned(),
        "SG. The figure in SG. shows nothing".to_owned(),
        "use sk-1234 or sk-test for the demo".to_owned(),
        "sk_live_ is the prefix of a live key".to_owned(),
        "123e4567-e89b-12d3-a456-426614174000".to_owned(),
        "commit 9fceb02d0ae598e95dc970b74767f19372d61af8".to_owned(),
        "-----BEGIN PUBLIC KEY-----".to_owned(),
        "-----BEGIN CERTIFICATE-----".to_owned(),
        // A JWT-shaped value is not a documented key format.
        join(&[
            "eyJhbGciOiJIUzI1NiJ9",
            ".",
            "eyJzdWIiOiJ4In0",
            ".",
            &fill("abc_DEF-123", 43),
        ]),
        "AKIA is how an access key id starts".to_owned(),
        "xoxb-short".to_owned(),
        random,
    ];
    for text in cases {
        assert_eq!(looks_like_known_key(text.as_bytes()), None, "{text}");
    }
}

#[test]
fn a_long_run_of_prefixes_stays_linear() {
    let mut text = String::new();
    for _ in 0..20_000 {
        text.push_str(&join(&["xo", "xb-"]));
    }
    assert_eq!(looks_like_known_key(text.as_bytes()), None);
    let long = join(&["sk", "-ant-", &"a".repeat(10_000)]);
    assert_eq!(looks_like_known_key(long.as_bytes()), None);
}
