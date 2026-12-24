//! TOTP: the RFC 6238 Appendix B vectors for all three hashes, the RFC 4226 Appendix D HOTP
//! values, and the base32 seed rules.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_broker::totp::{self, Algorithm, Params};
use bma_types::Code;

/// The RFC's ASCII seeds: "1234567890" repeated, cut to the hash's size.
fn seed(len: usize) -> Vec<u8> {
    b"1234567890".iter().copied().cycle().take(len).collect()
}

fn params(algorithm: Algorithm, digits: u8, period: u32) -> Params {
    Params {
        digits,
        period,
        algorithm,
    }
}

const TIMES: [u64; 6] = [
    59,
    1_111_111_109,
    1_111_111_111,
    1_234_567_890,
    2_000_000_000,
    20_000_000_000,
];

#[test]
fn rfc6238_appendix_b_vectors() {
    let table: [(Algorithm, usize, [&str; 6]); 3] = [
        (
            Algorithm::Sha1,
            20,
            [
                "94287082", "07081804", "14050471", "89005924", "69279037", "65353130",
            ],
        ),
        (
            Algorithm::Sha256,
            32,
            [
                "46119246", "68084774", "67062674", "91819424", "90698825", "77737706",
            ],
        ),
        (
            Algorithm::Sha512,
            64,
            [
                "90693936", "25091201", "99943326", "93441116", "38618901", "47863826",
            ],
        ),
    ];
    for (algorithm, len, codes) in table {
        for (t, expected) in TIMES.iter().zip(codes) {
            let code = totp::code(&seed(len), *t, params(algorithm, 8, 30)).unwrap();
            assert_eq!(code.as_str(), expected, "{algorithm:?} at {t}");
        }
    }
}

#[test]
fn rfc4226_appendix_d_hotp_values() {
    // A period of one second makes the counter equal to `t`.
    let expected = [
        "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871",
        "520489",
    ];
    for (counter, want) in expected.iter().enumerate() {
        let code = totp::code(&seed(20), counter as u64, params(Algorithm::Sha1, 6, 1)).unwrap();
        assert_eq!(code.as_str(), *want);
    }
}

#[test]
fn seven_digits_are_zero_padded_and_codes_around_are_three_periods() {
    let p = params(Algorithm::Sha1, 7, 30);
    let [prev, now, next] = totp::codes_around(&seed(20), 1_111_111_109, p).unwrap();
    assert_eq!(now.len(), 7);
    assert_eq!(
        prev.as_str(),
        totp::code(&seed(20), 1_111_111_079, p).unwrap().as_str()
    );
    assert_eq!(
        next.as_str(),
        totp::code(&seed(20), 1_111_111_139, p).unwrap().as_str()
    );
    // At t = 0 the previous period saturates to the current one.
    let [prev, now, _] = totp::codes_around(&seed(20), 0, p).unwrap();
    assert_eq!(prev.as_str(), now.as_str());
}

#[test]
fn bad_parameters_are_refused() {
    for (digits, period) in [(5, 30), (9, 30), (6, 0), (6, totp::MAX_PERIOD + 1)] {
        assert_eq!(
            totp::code(&seed(20), 59, params(Algorithm::Sha1, digits, period)).err(),
            Some(Code::SecretFormatUnsupported)
        );
    }
}

/// RFC 4648 base32 of `bytes`, upper case, padded: the test's own encoder.
fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    for chunk in bytes.chunks(5) {
        let mut block = [0u8; 5];
        block[..chunk.len()].copy_from_slice(chunk);
        let value = block.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
        let symbols = [2, 4, 5, 7, 8][chunk.len() - 1];
        for i in 0..8 {
            if i < symbols {
                out.push(ALPHABET[((value >> (35 - 5 * i)) & 31) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[test]
fn a_seed_reads_as_authenticator_apps_read_it() {
    let text = base32(&seed(20));
    assert_eq!(*totp::decode_seed(text.as_bytes()).unwrap(), seed(20));
    let spaced: String = text
        .trim_end_matches('=')
        .to_ascii_lowercase()
        .chars()
        .enumerate()
        .flat_map(|(i, c)| {
            if i > 0 && i % 4 == 0 {
                vec![' ', c]
            } else {
                vec![c]
            }
        })
        .collect();
    assert_eq!(*totp::decode_seed(spaced.as_bytes()).unwrap(), seed(20));
    let dashed = format!("{}-{}", &text[..4], &text[4..]);
    assert_eq!(*totp::decode_seed(dashed.as_bytes()).unwrap(), seed(20));
    // 11 bytes: a length that ends mid-group, with padding.
    let odd = base32(&seed(11));
    assert!(odd.ends_with('='));
    assert_eq!(*totp::decode_seed(odd.as_bytes()).unwrap(), seed(11));
}

#[test]
fn anything_else_is_refused() {
    let good = base32(&seed(20));
    let cases = [
        String::new(),
        format!("{good}1"),                       // `1` is not base32
        format!("{}={}", &good[..8], &good[8..]), // padding inside
        format!("{}+{}", &good[..8], &good[8..]),
        "otpauth://totp/x?secret=AAAA".to_owned(),
        base32(&seed(9)),            // under 80 bits
        format!("{}A", &good[..16]), // 17 symbols: impossible length
    ];
    for case in cases {
        assert_eq!(
            totp::decode_seed(case.as_bytes()).err(),
            Some(Code::SecretValueInvalid),
            "{case}"
        );
    }
}
