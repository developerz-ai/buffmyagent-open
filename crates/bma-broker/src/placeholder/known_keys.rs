//! [`looks_like_known_key`]: documented provider key formats, found in text an agent sent.
//!
//! Per "Friction" a call is refused only on a known format match: anything else runs. So every
//! row is a format its vendor documents, matched by prefix, then a charset and a length, with
//! no token character just before or after. A shape that many harmless strings share (a JWT, a
//! UUID, hex digests, random base64) is not a row. Prefixes are found with Aho-Corasick, each
//! candidate's tail is read at most [`MAX_TAIL`] bytes: linear in the input, no backtracking.
//! The result names the row and the offsets, never the matched text.

use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, MatchKind};

/// The longest tail any row reads.
pub const MAX_TAIL: usize = 256;

/// A match: which format, whether the vendor marks it a test key, and where it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnownKey {
    /// The row's name, `github_token` for instance.
    pub name: &'static str,
    /// A test-mode key (Stripe `sk_test_`): still a credential, flagged for the wording.
    pub test: bool,
    /// Byte offset of the first byte.
    pub start: usize,
    /// Byte offset just past the last byte.
    pub end: usize,
}

#[derive(Clone, Copy)]
enum Tail {
    /// `[A-Z0-9]`.
    UpperAlnum,
    /// `[A-Za-z0-9]`.
    Base62,
    /// `[A-Za-z0-9_]`.
    Word,
    /// `[A-Za-z0-9_-]`.
    Base64Url,
    /// `[A-Za-z0-9-]`.
    Dashed,
    /// `[0-9a-f]`.
    LowerHex,
    /// SendGrid: 22 base64url, `.`, 43 base64url.
    SendGrid,
    /// `-----BEGIN <label>PRIVATE KEY-----`, label `[A-Z ]{0,24}`.
    PemPrivate,
}

struct Row {
    name: &'static str,
    prefix: &'static str,
    tail: Tail,
    min: usize,
    max: usize,
    test: bool,
    /// Where the vendor documents the format. Read by reviewers, not by code.
    #[allow(dead_code)]
    source: &'static str,
}

const fn row(
    name: &'static str,
    prefix: &'static str,
    tail: Tail,
    len: (usize, usize),
    source: &'static str,
) -> Row {
    Row {
        name,
        prefix,
        tail,
        min: len.0,
        max: len.1,
        test: false,
        source,
    }
}

const fn test(mut row: Row) -> Row {
    row.test = true;
    row
}

const IAM: &str = "AWS IAM User Guide, identifiers: unique ID prefixes (AKIA, ASIA)";
const GITHUB: &str = "GitHub Docs, about authentication: GitHub's token formats";
const SLACK: &str = "Slack API docs, authentication: token types";
const STRIPE: &str = "Stripe Docs, API keys: key prefixes";
const OPENAI: &str = "OpenAI API reference, authentication: API keys";

const ROWS: &[Row] = &[
    row("aws_access_key_id", "AKIA", Tail::UpperAlnum, (16, 16), IAM),
    row("aws_access_key_id", "ASIA", Tail::UpperAlnum, (16, 16), IAM),
    row("github_token", "ghp_", Tail::Base62, (36, 36), GITHUB),
    row("github_token", "gho_", Tail::Base62, (36, 36), GITHUB),
    row("github_token", "ghu_", Tail::Base62, (36, 36), GITHUB),
    row("github_token", "ghs_", Tail::Base62, (36, 36), GITHUB),
    row("github_token", "ghr_", Tail::Base62, (36, 36), GITHUB),
    row("github_token", "github_pat_", Tail::Word, (50, 255), GITHUB),
    row("slack_token", "xoxb-", Tail::Dashed, (20, 255), SLACK),
    row("slack_token", "xoxp-", Tail::Dashed, (20, 255), SLACK),
    row("slack_token", "xoxa-", Tail::Dashed, (20, 255), SLACK),
    row("slack_token", "xoxr-", Tail::Dashed, (20, 255), SLACK),
    row("slack_token", "xoxs-", Tail::Dashed, (20, 255), SLACK),
    row("stripe_key", "sk_live_", Tail::Base62, (16, 255), STRIPE),
    row("stripe_key", "rk_live_", Tail::Base62, (16, 255), STRIPE),
    test(row(
        "stripe_key",
        "sk_test_",
        Tail::Base62,
        (16, 255),
        STRIPE,
    )),
    test(row(
        "stripe_key",
        "rk_test_",
        Tail::Base62,
        (16, 255),
        STRIPE,
    )),
    row("openai_key", "sk-proj-", Tail::Base64Url, (40, 255), OPENAI),
    row(
        "openai_key",
        "sk-svcacct-",
        Tail::Base64Url,
        (40, 255),
        OPENAI,
    ),
    row(
        "openai_key",
        "sk-admin-",
        Tail::Base64Url,
        (40, 255),
        OPENAI,
    ),
    row("openai_key", "sk-", Tail::Base62, (48, 48), OPENAI),
    row(
        "anthropic_key",
        "sk-ant-",
        Tail::Base64Url,
        (32, 255),
        "Anthropic API docs, getting started: API keys",
    ),
    row(
        "google_api_key",
        "AIza",
        Tail::Base64Url,
        (35, 35),
        "Google Cloud docs, API keys",
    ),
    row(
        "sendgrid_key",
        "SG.",
        Tail::SendGrid,
        (66, 66),
        "Twilio SendGrid docs, API keys",
    ),
    row(
        "twilio_api_key",
        "SK",
        Tail::LowerHex,
        (32, 32),
        "Twilio docs, API keys: SID prefix SK",
    ),
    row(
        "npm_token",
        "npm_",
        Tail::Base62,
        (36, 36),
        "npm Docs, about access tokens: token format",
    ),
    row(
        "private_key_pem",
        "-----BEGIN ",
        Tail::PemPrivate,
        (16, 40),
        "RFC 7468, textual encodings: PRIVATE KEY labels",
    ),
];

fn matcher() -> Option<&'static AhoCorasick> {
    static MATCHER: OnceLock<Option<AhoCorasick>> = OnceLock::new();
    MATCHER
        .get_or_init(|| {
            AhoCorasick::builder()
                .match_kind(MatchKind::Standard)
                .build(ROWS.iter().map(|row| row.prefix))
                .ok()
        })
        .as_ref()
}

fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

/// The first documented key format in `bytes`, or `None`. At one offset the longest matching
/// prefix wins (`sk-ant-` over `sk-`).
#[must_use]
pub fn looks_like_known_key(bytes: &[u8]) -> Option<KnownKey> {
    let mut best: Option<(KnownKey, usize)> = None;
    for found in matcher()?.find_overlapping_iter(bytes) {
        let row = &ROWS[found.pattern().as_usize()];
        let start = found.start();
        let pem = matches!(row.tail, Tail::PemPrivate);
        if !pem && start > 0 && is_token(bytes[start - 1]) {
            continue;
        }
        let Some(len) = tail_len(row, &bytes[found.end()..]) else {
            continue;
        };
        let end = found.end() + len;
        if !pem && bytes.get(end).copied().is_some_and(is_token) {
            continue;
        }
        let key = KnownKey {
            name: row.name,
            test: row.test,
            start,
            end,
        };
        let better = best.is_none_or(|(old, prefix)| {
            start < old.start || (start == old.start && row.prefix.len() > prefix)
        });
        if better {
            best = Some((key, row.prefix.len()));
        }
    }
    best.map(|(key, _)| key)
}

/// The tail's length when `rest` starts with a tail the row accepts.
fn tail_len(row: &Row, rest: &[u8]) -> Option<usize> {
    let rest = &rest[..rest.len().min(MAX_TAIL + 1)];
    let class = |b: &u8| match row.tail {
        Tail::UpperAlnum => b.is_ascii_uppercase() || b.is_ascii_digit(),
        Tail::Base62 => b.is_ascii_alphanumeric(),
        Tail::Word => b.is_ascii_alphanumeric() || *b == b'_',
        Tail::Base64Url | Tail::SendGrid => is_token(*b),
        Tail::Dashed => b.is_ascii_alphanumeric() || *b == b'-',
        Tail::LowerHex => b.is_ascii_digit() || (b'a'..=b'f').contains(b),
        Tail::PemPrivate => b.is_ascii_uppercase() || *b == b' ',
    };
    match row.tail {
        Tail::SendGrid => {
            let first = rest.iter().take_while(|b| class(b)).count();
            let second = rest
                .get(first + 1..)?
                .iter()
                .take_while(|b| class(b))
                .count();
            (first == 22 && rest.get(first) == Some(&b'.') && second == 43).then_some(66)
        }
        Tail::PemPrivate => {
            // The label and `PRIVATE KEY` are one run of `[A-Z ]`, then the closing dashes.
            let label = rest.iter().take(36).take_while(|b| class(b)).count();
            let closed = rest[..label].ends_with(b"PRIVATE KEY")
                && rest.get(label..label + 5) == Some(b"-----".as_slice());
            closed.then_some(label + 5)
        }
        _ => {
            let len = rest.iter().take_while(|b| class(b)).count();
            (row.min..=row.max).contains(&len).then_some(len)
        }
    }
}
