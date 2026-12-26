//! Step 8's budget: rows scrubbed and written as JSON lines while they are read, so a call holds
//! at most `limits.max_response_bytes` of lines. A row that would pass it ends the read with
//! `truncated: true` and [`BYTES_HINT`]: the rows already read are valid, so they are kept rather
//! than refused. Past `inline_bytes` only the first [`PREVIEW_ROWS`] stay as values; the lines go
//! to a handle ([`super::rows::finish`]).

use bma_broker::{Limits, Needles};
use serde_json::Value;

use super::rows::PREVIEW_ROWS;
use crate::message::ExecRequest;
use crate::result::{Removed, SqlColumn};

/// The hint of a result `limits.max_response_bytes` cut: raising `max_rows` would not help.
pub const BYTES_HINT: &str =
    "add LIMIT and OFFSET or select fewer columns: the rows passed max_response_bytes";

/// The budget of `request` with `max_rows` (from [`max_rows`]).
#[must_use]
pub fn budget(request: &ExecRequest, max_rows: usize) -> Budget {
    let limits = Limits::from(request.limits);
    Budget {
        max_rows,
        max_bytes: limits.max_response_bytes,
        inline_bytes: limits.inline_bytes,
    }
}

/// What a call may read: rows, response bytes, and bytes kept inline.
#[derive(Clone, Copy, Debug)]
pub struct Budget {
    /// `max_rows`, with its default and ceiling.
    pub max_rows: usize,
    /// `limits.max_response_bytes`: the JSON lines of every kept row fit in it.
    pub max_bytes: u64,
    /// `limits.inline_bytes`: past it only the first [`PREVIEW_ROWS`] stay as values.
    pub inline_bytes: u64,
}

/// What a dialect read from the database, built one row at a time so memory stays within the
/// budget: each row is scrubbed, written as a JSON line, and kept as a value only while the lines
/// still fit inline (then the first [`PREVIEW_ROWS`]).
#[derive(Debug)]
pub struct Collected {
    /// The result columns, names scrubbed.
    pub columns: Vec<SqlColumn>,
    /// The rows kept as values: all of them, or the preview.
    pub rows: Vec<Vec<Value>>,
    /// Every kept row as a JSON line.
    pub lines: Vec<u8>,
    /// The rows kept.
    pub kept: u64,
    /// `max_rows` cut the set.
    pub truncated: bool,
    /// The byte budget cut the set (it also sets `truncated`).
    pub over_bytes: bool,
    /// Rows the statement changed.
    pub affected: u64,
    /// Replacements the scrub made.
    pub redactions: u64,
    /// What the statement took away and nobody agreed to: it was rolled back.
    pub removed: Option<Removed>,
    pub(super) budget: Budget,
}

impl Collected {
    /// An empty set of `columns` (scrubbed here) under `budget`.
    #[must_use]
    pub fn new(mut columns: Vec<SqlColumn>, budget: Budget, needles: &Needles) -> Self {
        let mut redactions = 0;
        for column in &mut columns {
            redactions += scrub_text(&mut column.name, needles);
        }
        Self {
            columns,
            rows: Vec::new(),
            lines: Vec::new(),
            kept: 0,
            truncated: false,
            over_bytes: false,
            affected: 0,
            redactions,
            removed: None,
            budget,
        }
    }

    /// No rows: the statement was rolled back, or not run, for `removed`.
    #[must_use]
    pub fn undone(removed: Removed, budget: Budget, needles: &Needles) -> Self {
        Self {
            removed: Some(removed),
            ..Self::new(Vec::new(), budget, needles)
        }
    }

    /// Keeps the row that `read` gives, as [`Self::push`] does. Once the set is cut, no row is read: a
    /// write goes on to its end for the number of rows it took, and not for their values.
    pub fn take(&mut self, read: impl FnOnce() -> Vec<Value>, needles: &Needles) -> bool {
        !self.truncated && self.push(read(), needles)
    }

    /// Keeps `row`, or answers `false` (and marks the set cut) when it is past `max_rows` or its
    /// line would pass `max_bytes`.
    pub fn push(&mut self, mut row: Vec<Value>, needles: &Needles) -> bool {
        if self.kept >= self.budget.max_rows as u64 {
            self.truncated = true;
            return false;
        }
        let redactions: u64 = row.iter_mut().map(|value| scrub(value, needles)).sum();
        let mut line = Vec::new();
        // Serializing a `Value` cannot fail.
        let _ = serde_json::to_writer(&mut line, &row);
        line.push(b'\n');
        if (self.lines.len() + line.len()) as u64 > self.budget.max_bytes {
            self.truncated = true;
            self.over_bytes = true;
            return false;
        }
        self.redactions += redactions;
        self.lines.extend_from_slice(&line);
        self.kept += 1;
        if self.lines.len() as u64 <= self.budget.inline_bytes {
            self.rows.push(row);
        } else {
            self.rows.truncate(PREVIEW_ROWS);
            if self.rows.len() < PREVIEW_ROWS {
                self.rows.push(row);
            }
        }
        true
    }
}

/// `text` scrubbed of the secret's forms; the number of replacements.
pub(super) fn scrub_text(text: &mut String, needles: &Needles) -> u64 {
    let (clean, count) = needles.scrub_str(text);
    if count > 0 {
        *text = clean;
    }
    count
}

/// Every string in `value`, object keys included, scrubbed of the secret's forms; the number of
/// replacements.
fn scrub(value: &mut Value, needles: &Needles) -> u64 {
    match value {
        Value::String(text) => scrub_text(text, needles),
        Value::Array(items) => items.iter_mut().map(|item| scrub(item, needles)).sum(),
        Value::Object(map) => {
            let mut count = 0;
            let entries = std::mem::take(map);
            for (mut key, mut item) in entries {
                count += scrub_text(&mut key, needles) + scrub(&mut item, needles);
                map.insert(key, item);
            }
            count
        }
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Map;

    const PW: &[u8] = b"made-up-secret-0001";

    fn needles() -> Needles {
        let secret = bma_broker::SecretBytes::new(PW.to_vec());
        Needles::build(&[&secret], &[]).unwrap().0
    }

    fn set(max_rows: usize, max_bytes: u64, inline_bytes: u64) -> Collected {
        let budget = Budget {
            max_rows,
            max_bytes,
            inline_bytes,
        };
        Collected::new(Vec::new(), budget, &needles())
    }

    #[test]
    fn the_byte_cap_ends_the_read_and_keeps_what_fit() {
        // Each line is `["xxxxxxxx"]\n`: 13 bytes.
        let row = || vec![Value::String("x".repeat(8))];
        let mut collected = set(1000, 30, 1000);
        assert!(collected.push(row(), &needles()));
        assert!(collected.push(row(), &needles()));
        assert!(
            !collected.push(row(), &needles()),
            "a third line passes 30 bytes"
        );
        assert_eq!((collected.kept, collected.lines.len()), (2, 26));
        assert!(collected.truncated && collected.over_bytes);
        // A row wider than the whole cap: nothing kept, the set is cut.
        let mut collected = set(1000, 10, 1000);
        assert!(!collected.push(row(), &needles()));
        assert_eq!((collected.kept, collected.rows.len()), (0, 0));
        assert!(collected.lines.is_empty() && collected.truncated);
    }

    #[test]
    fn once_the_set_is_cut_no_value_is_read() {
        let mut collected = set(2, 1 << 20, 100);
        let mut read = 0;
        for _ in 0..50 {
            let row = || {
                read += 1;
                vec![Value::from(1)]
            };
            collected.take(row, &needles());
        }
        assert_eq!(
            (collected.kept, read),
            (2, 3),
            "the third says that it is cut"
        );
    }

    #[test]
    fn past_inline_only_the_preview_stays_as_values() {
        let mut collected = set(1000, 1 << 20, 100);
        for n in 0..50 {
            assert!(collected.push(vec![Value::from(n)], &needles()));
        }
        assert_eq!(collected.kept, 50);
        assert_eq!(collected.rows.len(), PREVIEW_ROWS);
        assert_eq!(collected.lines.iter().filter(|b| **b == b'\n').count(), 50);
        assert!(!collected.truncated);
        let mut collected = set(3, 1 << 20, 100);
        for n in 0..3 {
            assert!(collected.push(vec![Value::from(n)], &needles()));
        }
        assert!(!collected.push(vec![Value::from(3)], &needles()));
        assert!(collected.truncated && !collected.over_bytes);
    }

    #[test]
    fn keys_and_column_names_are_scrubbed() {
        let pw = std::str::from_utf8(PW).unwrap();
        let columns = vec![SqlColumn {
            name: pw.to_owned(),
            kind: "TEXT".into(),
        }];
        let budget = Budget {
            max_rows: 10,
            max_bytes: 1 << 20,
            inline_bytes: 1 << 20,
        };
        let mut collected = Collected::new(columns, budget, &needles());
        let mut object = Map::new();
        object.insert(pw.to_owned(), Value::String(pw.to_owned()));
        assert!(collected.push(vec![Value::Object(object)], &needles()));
        let text = format!(
            "{:?}{}",
            collected.columns,
            String::from_utf8_lossy(&collected.lines)
        );
        assert!(!text.contains(pw), "{text}");
        assert!(!format!("{:?}", collected.rows).contains(pw));
        assert_eq!(collected.redactions, 3);
    }
}
