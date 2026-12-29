//! The redactor: nothing of a secret leaves in a body, a header, a URL or an error.
//!
//! [`Needles`] holds every form a secret may come back in (`forms.rs`, `escape_forms.rs` and
//! `web_forms.rs` list them). Matching is
//! Aho-Corasick, leftmost longest, on the compact automaton: its memory is a small multiple of
//! the pattern bytes, where the dense one takes a gigabyte for a 64 KiB secret. The automaton
//! holds every form for as long as it lives, and is the one copy this module does not wipe.
//!
//! [`Redactor`] runs it over a stream. It holds back `longest needle - 1` bytes at each scan so
//! a secret split across two chunks is still found, and scans only once as many new bytes
//! again have come in, so a stream of tiny chunks costs in proportion to its length, not to its
//! length times the secret's.

#![allow(clippy::disallowed_methods)]

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};
use bma_types::Code;
use bytes::Bytes;
use memchr::memmem;
use zeroize::Zeroizing;

use crate::forms::encodings;
use crate::secret::SecretBytes;
use crate::warning::Warning;
use crate::web_forms::web_forms;

/// What a match is replaced with.
pub const REDACTED: &[u8] = b"[redacted]";
/// A value shorter than this cannot be scrubbed and is refused at seal time.
pub const MIN_SECRET: usize = 4;
/// A value shorter than this is scrubbed with a [`Warning::ShortSecret`]: false matches are
/// likely.
pub const SHORT_SECRET: usize = 8;

/// The most secret bytes of one call that are looked for in the spellings of a web page and a URL
/// too (`web_forms.rs`). They double what the matcher holds; a key file's lines are far under it.
/// Only the secrets count: the plain text a rule writes around one does not.
pub const WEB_FORMS_MAX: usize = 16 * 1024;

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
    pub fn build<'s>(
        secrets: &[&'s SecretBytes],
        extra: &[&'s [u8]],
    ) -> Result<(Self, Vec<Warning>), Code> {
        let secrets = secrets.iter().map(|secret| secret.expose()).collect();
        Self::of(secrets, extra)
    }

    /// [`Self::build`] over the bytes of each secret.
    fn of<'s>(secrets: Vec<&'s [u8]>, extra: &[&'s [u8]]) -> Result<(Self, Vec<Warning>), Code> {
        let mut forms: Vec<crate::escape_forms::Form> = Vec::new();
        let mut warnings = Vec::new();
        for value in &secrets {
            if value.len() < MIN_SECRET {
                return Err(Code::SecretValueInvalid);
            }
            if value.len() < SHORT_SECRET && !warnings.contains(&Warning::ShortSecret) {
                warnings.push(Warning::ShortSecret);
            }
        }
        // One text of many rules is encoded once.
        let distinct = |mut texts: Vec<&'s [u8]>| {
            texts.sort_unstable();
            texts.dedup();
            texts
        };
        let secrets = distinct(secrets);
        let extra = extra.iter().copied();
        let extra = distinct(extra.filter(|value| value.len() >= MIN_SECRET).collect());
        let web = secrets.iter().map(|text| text.len()).sum::<usize>() <= WEB_FORMS_MAX;
        for text in &secrets {
            forms.extend(encodings(text));
            if web {
                forms.extend(web_forms(text));
            }
        }
        for text in extra {
            forms.extend(encodings(text));
            // A page and a URL are written character by character: a text with a secret in it is
            // shown with that secret in the same spelling, which is looked for already.
            let holds = |secret: &&[u8]| memmem::find(text, secret).is_some();
            if web && !secrets.iter().any(holds) {
                forms.extend(web_forms(text));
            }
        }
        // A form dropped here, empty or a duplicate, is wiped as it goes: each wipes itself.
        forms.retain(|form| !form.is_empty());
        forms.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
        forms.dedup_by(|a, b| a.as_slice() == b.as_slice());
        if forms.is_empty() {
            return Ok((Self::none(), warnings));
        }
        let longest = forms.iter().map(|form| form.len()).max().unwrap_or(0);
        let multiline = forms.iter().any(|form| form.contains(&b'\n'));
        let built = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .kind(Some(AhoCorasickKind::ContiguousNFA))
            .build(forms.iter().map(|form| form.as_slice()));
        drop(forms);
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

/// What a call's needles are built from.
#[derive(Default)]
pub(crate) struct Forms<'a> {
    pub(crate) secrets: Vec<&'a SecretBytes>,
    /// Secrets that are a part of a value: a half of a `basic_pair`, the keys of an AWS one.
    pub(crate) keys: Vec<Zeroizing<Vec<u8>>>,
    /// Texts with a secret in them: a `basic` pair, an AWS value, what a rule renders.
    pub(crate) around: Vec<Zeroizing<Vec<u8>>>,
}

impl<'a> Forms<'a> {
    pub(crate) fn of(secret: &'a SecretBytes, around: Vec<Zeroizing<Vec<u8>>>) -> Self {
        Self {
            secrets: vec![secret],
            keys: Vec::new(),
            around,
        }
    }

    /// What is a secret by itself.
    fn whole(&self) -> impl Iterator<Item = &[u8]> {
        let secrets = self.secrets.iter().map(|secret| secret.expose());
        secrets.chain(self.keys.iter().map(|key| key.as_slice()))
    }

    pub(crate) fn needles(&self) -> Result<(Needles, Vec<Warning>), Code> {
        let secrets: Vec<&[u8]> = self.whole().collect();
        if secrets.is_empty() {
            return Ok((Needles::none(), Vec::new()));
        }
        let around: Vec<&[u8]> = self.around.iter().map(|text| text.as_slice()).collect();
        Needles::of(secrets, &around)
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Forms<'_> {
    /// All of them, the secrets first.
    pub(crate) fn texts(&self) -> impl Iterator<Item = &[u8]> {
        self.whole()
            .chain(self.around.iter().map(|text| text.as_slice()))
    }
}

/// Copies of `secrets` that wipe themselves, for a matcher built on another thread (`scrub.rs`).
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn copies_of(secrets: &[&SecretBytes]) -> Vec<SecretBytes> {
    let copy = |secret: &&SecretBytes| SecretBytes::new(secret.expose().to_vec());
    secrets.iter().map(copy).collect()
}

/// Scrubs a stream. Push chunks in order, then [`Redactor::finish`].
pub struct Redactor {
    needles: Needles,
    held: Vec<u8>,
    count: u64,
    scanned: u64,
}

impl Redactor {
    /// A redactor over `needles`.
    #[must_use]
    pub fn new(needles: Needles) -> Self {
        Self {
            needles,
            held: Vec::new(),
            count: 0,
            scanned: 0,
        }
    }

    /// The bytes of `chunk` and of earlier held bytes that can go out now. Nothing is scanned
    /// until as many bytes are held as two holdbacks: each scan then lets at least half of what
    /// it read go, so the work over a stream is at most twice its length, whatever the chunks.
    pub fn push(&mut self, chunk: &[u8]) -> Bytes {
        if self.needles.matcher.is_none() {
            return Bytes::copy_from_slice(chunk);
        }
        self.held.extend_from_slice(chunk);
        let hold = self.needles.longest.saturating_sub(1);
        if chunk.is_empty() || self.held.len() < 2 * hold {
            return Bytes::new();
        }
        let safe = self.held.len() - hold;
        let mut out = Vec::with_capacity(safe);
        self.scanned += self.held.len() as u64;
        let (count, consumed) = self.needles.replace_until(&self.held, safe, &mut out);
        self.count += count;
        self.held.drain(..consumed);
        Bytes::from(out)
    }

    /// The held bytes, scrubbed. The stream is over.
    pub fn finish(&mut self) -> Bytes {
        let held = std::mem::take(&mut self.held);
        self.scanned += held.len() as u64;
        let (out, count) = self.needles.scrub(&held);
        self.count += count;
        Bytes::from(out)
    }

    /// The bytes handed to the matcher so far: what the stream has cost.
    #[must_use]
    pub fn scanned(&self) -> u64 {
        self.scanned
    }

    /// Replacements so far.
    #[must_use]
    pub fn count(&self) -> u64 {
        self.count
    }
}
