//! The redactor: nothing of a secret leaves in a body, a header, a URL or an error.
//!
//! [`Needles`] holds every form a secret may come back in: raw bytes, base64, base64url with and
//! without padding, percent-encoded (the reserved bytes, or every byte), every byte as a JSON
//! `\u00XX` escape, the JSON string a serializer writes (`escape_forms`), lower and upper hex.
//! Matching is Aho-Corasick, leftmost longest, on the compact automaton: its memory is a small
//! multiple of the pattern bytes, where the dense one takes a gigabyte for a 64 KiB secret. [`Redactor`] runs it over a stream, holding back `longest needle - 1` bytes at each
//! chunk boundary so a secret split across two chunks is still found.

#![allow(clippy::disallowed_methods)]

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use bma_types::Code;
use bytes::Bytes;

use crate::escape_forms::{escaped_whole, json_minimal};
use crate::secret::SecretBytes;
use crate::warning::Warning;

/// What a match is replaced with.
pub const REDACTED: &[u8] = b"[redacted]";
/// A value shorter than this cannot be scrubbed and is refused at seal time.
pub const MIN_SECRET: usize = 4;
/// A value shorter than this is scrubbed with a [`Warning::ShortSecret`]: false matches are
/// likely.
pub const SHORT_SECRET: usize = 8;

/// The forms of the secrets used in one call.
#[derive(Clone)]
pub struct Needles {
    matcher: Option<AhoCorasick>,
    longest: usize,
    multiline: bool,
}

impl Needles {
    /// No secret: nothing to scrub.
    #[must_use]
    pub fn none() -> Self {
        Self {
            matcher: None,
            longest: 0,
            multiline: false,
        }
    }

    /// The needles for `secrets` and for `extra` forms an injection builds (the `basic` pair).
    /// A secret under [`MIN_SECRET`] bytes is [`Code::SecretValueInvalid`], the code a seal refuses it with; one under
    /// [`SHORT_SECRET`] adds a warning.
    pub fn build(secrets: &[&SecretBytes], extra: &[&[u8]]) -> Result<(Self, Vec<Warning>), Code> {
        let mut forms: Vec<Vec<u8>> = Vec::new();
        let mut warnings = Vec::new();
        for secret in secrets {
            let value = secret.expose();
            if value.len() < MIN_SECRET {
                return Err(Code::SecretValueInvalid);
            }
            if value.len() < SHORT_SECRET && !warnings.contains(&Warning::ShortSecret) {
                warnings.push(Warning::ShortSecret);
            }
            forms.extend(encodings(value));
        }
        for value in extra.iter().filter(|value| value.len() >= MIN_SECRET) {
            forms.extend(encodings(value));
        }
        forms.retain(|form| !form.is_empty());
        forms.sort();
        forms.dedup();
        if forms.is_empty() {
            return Ok((Self::none(), warnings));
        }
        let longest = forms.iter().map(Vec::len).max().unwrap_or(0);
        let multiline = forms.iter().any(|form| form.contains(&b'\n'));
        let built = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .kind(Some(AhoCorasickKind::ContiguousNFA))
            .build(&forms);
        zeroize::Zeroize::zeroize(&mut forms);
        let matcher = built.map_err(|_| Code::SecretFormatUnsupported)?;
        Ok((
            Self {
                matcher: Some(matcher),
                longest,
                multiline,
            },
            warnings,
        ))
    }

    /// The heap bytes the matcher holds. It holds every form of the secret: it lives as long as
    /// the call, or as long as the credential a caller built it for.
    #[must_use]
    pub fn memory_usage(&self) -> usize {
        self.matcher.as_ref().map_or(0, AhoCorasick::memory_usage)
    }

    /// Whether these needles replace the whole of `secret`: they were built for it.
    pub(crate) fn covers(&self, secret: &SecretBytes) -> bool {
        self.scrub(secret.expose()) == (REDACTED.to_vec(), 1)
    }

    /// True when a form contains a newline (a multi-line secret, such as a PEM key): a line
    /// stream may then not be scrubbed one line at a time.
    #[must_use]
    pub fn spans_lines(&self) -> bool {
        self.multiline
    }

    /// `input` with every match replaced, and the number of replacements.
    #[must_use]
    pub fn scrub(&self, input: &[u8]) -> (Vec<u8>, u64) {
        let mut out = Vec::with_capacity(input.len());
        let count = self.replace_until(input, input.len(), &mut out);
        let consumed = count.1;
        out.extend_from_slice(&input[consumed..]);
        (out, count.0)
    }

    /// A string scrubbed: a header value, a URL, a cause.
    #[must_use]
    pub fn scrub_str(&self, input: &str) -> (String, u64) {
        let (bytes, count) = self.scrub(input.as_bytes());
        (String::from_utf8_lossy(&bytes).into_owned(), count)
    }

    /// Replaces every match that starts before `safe` and appends the bytes before `safe` (and
    /// any match that crosses it) to `out`. Returns the replacements and how far it consumed.
    fn replace_until(&self, input: &[u8], safe: usize, out: &mut Vec<u8>) -> (u64, usize) {
        let mut cursor = 0;
        let mut count = 0;
        if let Some(matcher) = &self.matcher {
            for found in matcher.find_iter(input) {
                if found.start() >= safe {
                    break;
                }
                out.extend_from_slice(&input[cursor..found.start()]);
                out.extend_from_slice(REDACTED);
                cursor = found.end();
                count += 1;
            }
        }
        if cursor < safe {
            out.extend_from_slice(&input[cursor..safe]);
            cursor = safe;
        }
        (count, cursor)
    }
}

fn encodings(value: &[u8]) -> Vec<Vec<u8>> {
    let mut forms = vec![
        value.to_vec(),
        STANDARD.encode(value).into_bytes(),
        STANDARD_NO_PAD.encode(value).into_bytes(),
        URL_SAFE.encode(value).into_bytes(),
        URL_SAFE_NO_PAD.encode(value).into_bytes(),
        percent_encode(value, false),
        percent_encode(value, true),
        hex::encode(value).into_bytes(),
        hex::encode_upper(value).into_bytes(),
    ];
    for engine in [&STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
        forms.extend(embedded_base64(value, engine));
    }
    forms.extend(escaped_whole(value));
    forms.extend(json_minimal(value));
    forms
}

/// The base64 characters that depend on `value` alone when it sits inside a larger encoded text
/// (`Bearer <secret>`, a JSON document), at each of the three byte offsets modulo 3: the
/// characters that mix in a neighbouring byte are dropped at both ends. Forms under
/// [`SHORT_SECRET`] characters are left out: in unrelated base64 they would match too much. So a
/// secret of 4 or 5 bytes gets no embedded form at all; it is scrubbed only whole and in its
/// plain encodings, under the `short_secret` warning.
fn embedded_base64(value: &[u8], engine: &base64::engine::GeneralPurpose) -> Vec<Vec<u8>> {
    (0..3usize)
        .filter_map(|shift| {
            let mut shifted = vec![0u8; shift];
            shifted.extend_from_slice(value);
            let encoded = engine.encode(&shifted).into_bytes();
            let first = (8 * shift).div_ceil(6);
            let last = 8 * shifted.len() / 6;
            let form = encoded.get(first..last)?.to_vec();
            (form.len() >= SHORT_SECRET).then_some(form)
        })
        .collect()
}

/// The secrets of a call and the forms its injections derive from them.
type Forms<'a> = (Vec<&'a SecretBytes>, Vec<zeroize::Zeroizing<Vec<u8>>>);

/// The target's credential and the proxy's login, with their derived forms.
pub(crate) fn forms_for<'a>(
    credential: Option<crate::fetch::Credential<'a>>,
    proxy: Option<&'a crate::proxy::ProxyHop<'a>>,
) -> Result<Forms<'a>, crate::error::Refusal> {
    let (mut secrets, mut derived) = (Vec::new(), Vec::new());
    if let Some(credential) = credential {
        secrets.push(credential.secret);
        derived.extend(credential.injection.derived_forms(credential.secret)?);
    }
    if let Some(login) = proxy.and_then(crate::proxy::ProxyHop::login) {
        secrets.push(login.secret);
        derived.push(login.pair());
    }
    Ok((secrets, derived))
}

/// Copies of `secrets` that wipe themselves, for a matcher built on another thread (`scrub.rs`).
pub(crate) fn copies_of(secrets: &[&SecretBytes]) -> Vec<SecretBytes> {
    let copy = |secret: &&SecretBytes| SecretBytes::new(secret.expose().to_vec());
    secrets.iter().map(copy).collect()
}

/// Every form of the target's credential and of the proxy's login.
pub(crate) fn needles_for(
    credential: Option<crate::fetch::Credential<'_>>,
    proxy: Option<&crate::proxy::ProxyHop<'_>>,
) -> Result<(Needles, Vec<Warning>), crate::error::Refusal> {
    let (secrets, derived) = forms_for(credential, proxy)?;
    if secrets.is_empty() {
        return Ok((Needles::none(), Vec::new()));
    }
    let extra: Vec<&[u8]> = derived.iter().map(|form| form.as_slice()).collect();
    Ok(Needles::build(&secrets, &extra)?)
}

/// Every byte but the RFC 3986 unreserved set as `%XX`, in lower or upper case hex.
pub(crate) fn percent_encode(value: &[u8], upper: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() * 3);
    for byte in value {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(byte) {
            out.push(*byte);
        } else if upper {
            out.extend_from_slice(format!("%{byte:02X}").as_bytes());
        } else {
            out.extend_from_slice(format!("%{byte:02x}").as_bytes());
        }
    }
    out
}

/// Scrubs a stream. Push chunks in order, then [`Redactor::finish`].
pub struct Redactor {
    needles: Needles,
    held: Vec<u8>,
    count: u64,
}

impl Redactor {
    /// A redactor over `needles`.
    #[must_use]
    pub fn new(needles: Needles) -> Self {
        Self {
            needles,
            held: Vec::new(),
            count: 0,
        }
    }

    /// The bytes of `chunk` (and of earlier held bytes) that can go out now.
    pub fn push(&mut self, chunk: &[u8]) -> Bytes {
        if self.needles.matcher.is_none() {
            return Bytes::copy_from_slice(chunk);
        }
        self.held.extend_from_slice(chunk);
        let hold = self.needles.longest.saturating_sub(1);
        let safe = self.held.len().saturating_sub(hold);
        let mut out = Vec::with_capacity(safe);
        let (count, consumed) = self.needles.replace_until(&self.held, safe, &mut out);
        self.count += count;
        self.held.drain(..consumed);
        Bytes::from(out)
    }

    /// The held bytes, scrubbed. The stream is over.
    pub fn finish(&mut self) -> Bytes {
        let held = std::mem::take(&mut self.held);
        let (out, count) = self.needles.scrub(&held);
        self.count += count;
        Bytes::from(out)
    }

    /// Replacements so far.
    #[must_use]
    pub fn count(&self) -> u64 {
        self.count
    }
}
