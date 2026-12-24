//! `handle.search`: a literal substring, or a bounded pattern on the `regex` crate's linear-time
//! engine (no backreferences or look-around by construction, compiled under size limits), at most
//! 256 characters. Up to 50 matches, each with its 0-based line, its byte column and about 200
//! bytes of context. The scan checks a deadline (5 s at most) and the request's cancel between
//! chunks; when either stops it, or a 51st match exists, `next` is where the following call
//! resumes.
//!
//! Matches are found within a line. A line longer than 1 MiB is searched in 1 MiB pieces that
//! overlap by 4 KiB: a match of up to 4 KiB (every literal, and a pattern's match of that length)
//! is found wherever the pieces are cut; a longer one that starts near the end of a piece may be
//! cut short there. A search stopped by the clock inside a long line resumes where it stopped
//! (`next.from`, the byte offset; a piece starts there too), and a call stops for the clock only
//! once that point moved, so paging always advances.
//! Every number of a `next` comes from the caller: one that does not fit the body (`at` or
//! `from` past its end, `from` before `at`) is refused, and the counters saturate.

use std::time::Instant;

use bma_capability::{Cancel, Json, Refusal};
use bma_types::Code;
use regex::bytes::{Regex, RegexBuilder};
use serde_json::{Value, json};

use crate::settings::SEARCH_OBJECT_MAX;
use crate::source::{Cursor, Source};

/// The most matches one call returns.
pub const MATCHES_MAX: u64 = 50;
/// The longest query, in characters.
pub const QUERY_MAX: usize = 256;
const CONTEXT: usize = 200;
const SEGMENT: usize = 1024 * 1024;
/// The bytes two pieces of one long line share: over four times [`QUERY_MAX`], the longest
/// literal in bytes.
const OVERLAP: usize = 4096;

/// Where a search resumes: the line, the byte offset its line starts at, the first column, and
/// the byte offset scanning resumes at (the line's start unless a search stopped inside it).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Resume {
    /// 0-based line.
    pub line: u64,
    /// Byte offset of that line's start.
    pub at: u64,
    /// Matches before this column of that line were returned already.
    pub column: u64,
    /// Byte offset scanning resumes at, at least `at`; `None` is `at`.
    pub from: Option<u64>,
}

/// A `handle.search` request, past the handle and project.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Query {
    /// The text.
    pub query: String,
    /// A pattern rather than a literal.
    pub pattern: bool,
    /// At most this many matches (1 to 50).
    pub max: Option<u64>,
    /// A previous answer's `next`.
    pub after: Option<Resume>,
}

fn invalid(cause: &'static str) -> Refusal {
    Refusal::from(Code::BrokerRequestInvalid).with_cause(cause)
}

/// Compiles the query. A refused pattern is not echoed.
pub(crate) fn compile(query: &Query) -> Result<Regex, Refusal> {
    let chars = query.query.chars().count();
    if chars == 0 || chars > QUERY_MAX {
        return Err(invalid("query is 1 to 256 characters"));
    }
    let pattern = if query.pattern {
        query.query.clone()
    } else {
        regex::escape(&query.query)
    };
    RegexBuilder::new(&pattern)
        .size_limit(1 << 20)
        .dfa_size_limit(2 << 20)
        .nest_limit(64)
        .build()
        .map_err(|_| invalid("pattern refused: too large, or a feature the engine has not"))
}

struct Scan {
    regex: Regex,
    max: usize,
    found: Vec<Value>,
    next: Option<Resume>,
    line: u64,
    line_at: u64,
    skip: u64,
}

impl Scan {
    /// Searches one piece of the current line, whose first byte is at column `base`, for the
    /// matches that start before `cut`: the next piece starts there.
    fn piece(&mut self, piece: &[u8], cut: usize, base: u64) {
        // From the end of the last match, which may lie past the start of this piece.
        let mut at = usize::try_from(self.skip.saturating_sub(base)).unwrap_or(usize::MAX);
        while at <= piece.len() {
            let Some(m) = self.regex.find_at(piece, at) else {
                return;
            };
            if m.start() >= cut && cut < piece.len() {
                return;
            }
            let column = base.saturating_add(m.start() as u64);
            if self.found.len() == self.max {
                self.next = Some(Resume {
                    line: self.line,
                    at: self.line_at,
                    column,
                    from: None,
                });
                return;
            }
            at = m.end().max(m.start() + 1);
            self.skip = base.saturating_add(at as u64);
            let context = context(piece, m.start(), m.end());
            self.found
                .push(json!({ "line": self.line, "column": column, "context": context }));
        }
    }
}

/// Where a piece that the line goes on after is cut: its last [`OVERLAP`] bytes are searched with
/// what follows them.
fn boundary(piece: &[u8]) -> usize {
    piece.len().saturating_sub(OVERLAP)
}

fn context(piece: &[u8], start: usize, end: usize) -> String {
    let pad = CONTEXT.saturating_sub(end - start) / 2;
    let mut from = start.saturating_sub(pad);
    let mut to = (from + CONTEXT).min(piece.len());
    // Whole characters only, when the text is UTF-8.
    while from < start && piece.get(from).is_some_and(|b| b & 0xC0 == 0x80) {
        from += 1;
    }
    while to > from && piece.get(to).is_some_and(|b| b & 0xC0 == 0x80) {
        to -= 1;
    }
    String::from_utf8_lossy(&piece[from..to]).into_owned()
}

/// Runs `query` over `src` until it ends, `max` matches and one more are found, `deadline`
/// passes or `cancel` fires.
pub(crate) fn search(
    src: &mut Source<'_>,
    query: &Query,
    deadline: Instant,
    cancel: &Cancel,
) -> Result<Json, Refusal> {
    if src.size() > SEARCH_OBJECT_MAX {
        return Err(Refusal::from(Code::HostResponseTooLarge));
    }
    let max = match query.max.unwrap_or(MATCHES_MAX) {
        n @ 1..=MATCHES_MAX => usize::try_from(n).unwrap_or(1),
        _ => return Err(invalid("max is 1 to 50")),
    };
    let after = query.after.unwrap_or_default();
    let size = src.size();
    let from = after.from.unwrap_or(after.at);
    if after.at > size || from < after.at || from > size {
        return Err(invalid("next does not fit the body"));
    }
    let mut scan = Scan {
        regex: compile(query)?,
        max,
        found: Vec::new(),
        next: None,
        line: after.line,
        line_at: after.at,
        skip: after.column,
    };
    let mut c = Cursor::new(src, from);
    let mut piece: Vec<u8> = Vec::new();
    // The column of the first byte not yet searched.
    let mut base = from - after.at;
    let mut timed_out = false;
    while scan.next.is_none() {
        // What was gathered of this line is searched before stopping, up to where the next call
        // resumes. The clock stops a call only once that point moved, so paging always advances.
        let cut = boundary(&piece);
        let resume = scan.line_at.saturating_add(base).saturating_add(cut as u64);
        let late = Instant::now() >= deadline && resume > from;
        if late || cancel.is_cancelled() {
            scan.piece(&piece, cut, base);
            base = base.saturating_add(cut as u64);
            timed_out = scan.next.is_none();
            break;
        }
        let (used, newline) = {
            let slice = c.slice()?;
            if slice.is_empty() {
                scan.piece(&piece, piece.len(), base);
                break;
            }
            let (body, newline) = match slice.iter().position(|&b| b == b'\n') {
                Some(at) => (&slice[..at], true),
                None => (slice, false),
            };
            let take = body.len().min(SEGMENT - piece.len());
            piece.extend_from_slice(&body[..take]);
            let full = piece.len() == SEGMENT;
            (take + usize::from(newline && !full), newline && !full)
        };
        c.pos += used as u64;
        if piece.len() == SEGMENT || newline {
            let cut = if newline {
                piece.len()
            } else {
                boundary(&piece)
            };
            scan.piece(&piece, cut, base);
            base = base.saturating_add(cut as u64);
            piece.drain(..cut);
        }
        if newline {
            scan.line = scan.line.saturating_add(1);
            scan.line_at = c.pos;
            scan.skip = 0;
            base = 0;
        }
    }
    let mut answer = Json::new();
    answer.insert("matches".into(), Value::Array(scan.found));
    if let Some(next) = scan.next {
        answer.insert("next".into(), resume(next));
        answer.insert("cut".into(), Value::from("max"));
    } else if timed_out {
        // Resumes at the first byte not searched, in the same line.
        let next = Resume {
            line: scan.line,
            at: scan.line_at,
            column: scan.skip,
            from: Some(scan.line_at.saturating_add(base)),
        };
        answer.insert("next".into(), resume(next));
        answer.insert("cut".into(), Value::from("time"));
    }
    Ok(answer)
}

fn resume(next: Resume) -> Value {
    let mut value = json!({ "line": next.line, "at": next.at, "column": next.column });
    if let Some(from) = next.from.filter(|from| *from != next.at) {
        value["from"] = Value::from(from);
    }
    value
}
