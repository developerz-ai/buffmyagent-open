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

/// Scans `bytes` and returns the findings in order, at most [`MAX_FINDINGS`].
#[must_use]
pub fn scan(bytes: &[u8]) -> Vec<Finding> {
    let text = String::from_utf8_lossy(bytes);
    let mut found = Vec::new();
    for (offset, c) in text.char_indices() {
        let kind = if is_zero_width(c) {
            Some(FindingKind::ZeroWidth)
        } else if is_bidi(c) {
            Some(FindingKind::Bidi)
        } else {
            None
        };
        if let Some(kind) = kind {
            found.push(Finding { kind, offset });
        }
    }
    for (offset, _) in text.match_indices("<!--") {
        found.push(Finding {
            kind: FindingKind::HtmlComment,
            offset,
        });
    }
    for marker in ["data:", "base64,"] {
        for (offset, _) in text.match_indices(marker) {
            let rest = &text[offset + marker.len()..];
            let run = rest.find(char::is_whitespace).unwrap_or(rest.len());
            if run > BLOB_BYTES {
                found.push(Finding {
                    kind: FindingKind::DataBlob,
                    offset,
                });
            }
        }
    }
    found.sort_by_key(|finding| finding.offset);
    found.dedup_by_key(|finding| (finding.offset, finding.kind));
    found.truncate(MAX_FINDINGS);
    found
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
