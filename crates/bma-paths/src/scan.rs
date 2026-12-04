//! Cheap scans of a file before it is written (`gold-standards-in-ai`, untrusted input).
//!
//! | Kind | Found when |
//! |---|---|
//! | `ZeroWidth` | U+200B–U+200D, U+2060–U+2064, U+FEFF, U+180E, U+00AD, or a tag character U+E0000–U+E007F |
//! | `Bidi` | U+202A–U+202E, U+2066–U+2069, U+200E, U+200F, U+061C |
//! | `HtmlComment` | `<!--`: text a renderer hides and a model reads |
//! | `DataBlob` | `data:` or `base64,` followed by more than 1 KiB without whitespace |
//!
//! Bytes that are not UTF-8 are scanned as decoded with replacement, so a broken byte cannot
//! hide what follows it. A finding is returned to the caller, who decides; the scan never
//! changes the bytes. Offsets are of the decoded text.

/// Bytes after a `data:` or `base64,` marker that make a blob.
pub const BLOB_BYTES: usize = 1024;
/// Findings returned at most: one is enough to hold a file.
pub const MAX_FINDINGS: usize = 64;

/// What the scan found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FindingKind {
    /// An invisible character.
    ZeroWidth,
    /// A bidirectional control character.
    Bidi,
    /// An HTML comment opener.
    HtmlComment,
    /// A long `data:` or `base64,` payload.
    DataBlob,
}

/// One finding, at a byte offset of the decoded text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Finding {
    /// What was found.
    pub kind: FindingKind,
    /// Where it starts.
    pub offset: usize,
}

/// Scans `bytes` and returns the findings in order, at most [`MAX_FINDINGS`]. Linear in the
/// input: the text is walked once for characters and once per marker within each run between
/// whitespace, and each kind keeps only its first [`MAX_FINDINGS`] (the earliest of all are
/// among them).
#[must_use]
pub fn scan(bytes: &[u8]) -> Vec<Finding> {
    let text = String::from_utf8_lossy(bytes);
    let mut found = Vec::new();
    let mut hidden = 0;
    let mut run_start = 0;
    for (offset, c) in text.char_indices() {
        let kind = if is_zero_width(c) {
            Some(FindingKind::ZeroWidth)
        } else if is_bidi(c) {
            Some(FindingKind::Bidi)
        } else {
            None
        };
        if let Some(kind) = kind
            && hidden < MAX_FINDINGS
        {
            hidden += 1;
            found.push(Finding { kind, offset });
        }
        if c.is_whitespace() {
            blobs(&text[run_start..offset], run_start, &mut found);
            run_start = offset + c.len_utf8();
        }
    }
    blobs(&text[run_start..], run_start, &mut found);
    found.extend(
        text.match_indices("<!--")
            .take(MAX_FINDINGS)
            .map(|(offset, _)| Finding {
                kind: FindingKind::HtmlComment,
                offset,
            }),
    );
    found.sort_by_key(|finding| finding.offset);
    found.dedup_by_key(|finding| (finding.offset, finding.kind));
    found.truncate(MAX_FINDINGS);
    found
}

/// The blobs of `run` (text with no whitespace, starting at `base`): a marker with more than
/// [`BLOB_BYTES`] after it, to the run's end. At most [`MAX_FINDINGS`] in all.
fn blobs(run: &str, base: usize, found: &mut Vec<Finding>) {
    for marker in ["data:", "base64,"] {
        let room = MAX_FINDINGS.saturating_sub(
            found
                .iter()
                .filter(|f| f.kind == FindingKind::DataBlob)
                .count(),
        );
        let blobs: Vec<Finding> = run
            .match_indices(marker)
            .take_while(|(at, _)| run.len() - at - marker.len() > BLOB_BYTES)
            .take(room)
            .map(|(at, _)| Finding {
                kind: FindingKind::DataBlob,
                offset: base + at,
            })
            .collect();
        found.extend(blobs);
    }
}

fn is_zero_width(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200D}'
            | '\u{2060}'..='\u{2064}'
            | '\u{FEFF}'
            | '\u{180E}'
            | '\u{00AD}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn is_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}'
    )
}
