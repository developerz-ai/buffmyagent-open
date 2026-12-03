//! Step 8: rows as JSON, their limits, and the result. Numbers past 2^53 and decimals are
//! strings, bytes base64url, timestamps ISO 8601 (with `Z` when the value is an instant). A type
//! this encoder does not know is `{"unsupported_type": "<name>"}`: cast it to text in the
//! statement. Over `inline_bytes`, every row goes to a handle as JSON lines and the result keeps
//! the first [`PREVIEW_ROWS`].

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_broker::{Limits, Needles, Refusal};
use bytes::Bytes;
use serde_json::{Map, Number, Value};

use crate::executor::Executor;
use crate::message::ExecRequest;
use crate::output;
use crate::result::{ExecWarning, SqlColumn, SqlResult};

/// `max_rows` when the request has none.
pub const DEFAULT_ROWS: u64 = 1000;
/// The ceiling of `max_rows`.
pub const MAX_ROWS: u64 = 100_000;
/// The rows a handle result keeps inline.
pub const PREVIEW_ROWS: usize = 20;
/// The hint of a cut result, word for word.
pub const NEXT_HINT: &str = "add LIMIT and OFFSET or raise max_rows";
/// The largest integer a JSON number carries exactly.
const EXACT: i128 = 1 << 53;

/// What a dialect read from the database.
#[derive(Debug, Default)]
pub struct Collected {
    /// The result columns.
    pub columns: Vec<SqlColumn>,
    /// The rows kept, at most `max_rows`.
    pub rows: Vec<Vec<Value>>,
    /// More rows were there.
    pub truncated: bool,
    /// Rows the statement changed.
    pub affected: u64,
}

/// `max_rows` with its default and ceiling. Zero is refused.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID` for zero.
pub fn max_rows(requested: Option<u64>) -> Result<usize, Refusal> {
    match requested {
        Some(0) => Err(Refusal::from(bma_types::Code::BrokerRequestInvalid).with_cause("max_rows")),
        other => Ok(usize::try_from(other.unwrap_or(DEFAULT_ROWS).min(MAX_ROWS)).unwrap_or(1000)),
    }
}

/// An integer: a number when exact in JSON, else its decimal text.
#[must_use]
pub fn int(value: i128) -> Value {
    if (-EXACT..=EXACT).contains(&value) {
        i64::try_from(value).map_or_else(|_| Value::String(value.to_string()), Value::from)
    } else {
        Value::String(value.to_string())
    }
}

/// A float: a number when finite, else `NaN`, `Infinity` or `-Infinity` as text.
#[must_use]
pub fn float(value: f64) -> Value {
    Number::from_f64(value).map_or_else(
        || {
            Value::String(if value.is_nan() {
                "NaN".into()
            } else if value > 0.0 {
                "Infinity".into()
            } else {
                "-Infinity".into()
            })
        },
        Value::Number,
    )
}

/// Bytes as base64url.
#[must_use]
pub fn bytes(value: &[u8]) -> Value {
    Value::String(URL_SAFE_NO_PAD.encode(value))
}

/// Text that should be UTF-8; bytes when it is not.
#[must_use]
pub fn text(value: &[u8]) -> Value {
    std::str::from_utf8(value).map_or_else(|_| bytes(value), |text| Value::String(text.into()))
}

/// JSON text, parsed; the text itself when it does not parse.
#[must_use]
pub fn json(value: &[u8]) -> Value {
    serde_json::from_slice(value).unwrap_or_else(|_| text(value))
}

/// The marker of a type this encoder does not read.
#[must_use]
pub fn unsupported(type_name: &str) -> Value {
    let mut marker = Map::new();
    marker.insert("unsupported_type".into(), Value::String(type_name.into()));
    Value::Object(marker)
}

/// Every string in `value` scrubbed of the secret's forms; the number of replacements.
fn scrub(value: &mut Value, needles: &Needles) -> u64 {
    match value {
        Value::String(text) => {
            let (clean, count) = needles.scrub_str(text);
            if count > 0 {
                *text = clean;
            }
            count
        }
        Value::Array(items) => items.iter_mut().map(|item| scrub(item, needles)).sum(),
        Value::Object(map) => map.values_mut().map(|item| scrub(item, needles)).sum(),
        _ => 0,
    }
}

/// The `sql` result: rows scrubbed, inline or in a handle; the redactions and a warning when the
/// handle dropped an older one.
///
/// # Errors
///
/// The handle sink's refusal.
pub fn finish(
    exec: &Executor,
    request: &ExecRequest,
    class: &str,
    mut collected: Collected,
    needles: &Needles,
) -> Result<(SqlResult, u64, Option<ExecWarning>), Refusal> {
    let mut redactions = 0;
    for row in &mut collected.rows {
        for value in row.iter_mut() {
            redactions += scrub(value, needles);
        }
    }
    let row_count = if collected.columns.is_empty() {
        collected.affected
    } else {
        collected.rows.len() as u64
    };
    let mut lines = Vec::new();
    for row in &collected.rows {
        // Serializing a `Value` cannot fail.
        if serde_json::to_writer(&mut lines, row).is_ok() {
            lines.push(b'\n');
        }
    }
    let inline = Limits::from(request.limits).inline_bytes;
    let (rows_inline, handle, warning) = if lines.len() as u64 <= inline {
        (collected.rows, None, None)
    } else {
        let (body, warning) = output::body_result(
            exec,
            request,
            Bytes::from(lines),
            Some("application/x-ndjson".into()),
        )?;
        collected.rows.truncate(PREVIEW_ROWS);
        (collected.rows, Some(body), warning)
    };
    let result = SqlResult {
        class: class.to_owned(),
        columns: collected.columns,
        rows_inline,
        row_count,
        truncated: collected.truncated,
        next: collected.truncated.then(|| NEXT_HINT.to_owned()),
        handle,
    };
    Ok((result, redactions, warning))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_past_two_to_the_53_are_text() {
        assert_eq!(int(EXACT), Value::from(9_007_199_254_740_992_i64));
        assert_eq!(int(EXACT + 1), Value::String("9007199254740993".into()));
        assert_eq!(float(f64::NAN), Value::String("NaN".into()));
        assert_eq!(max_rows(None).unwrap(), 1000);
        assert_eq!(max_rows(Some(1_000_000)).unwrap(), 100_000);
        assert!(max_rows(Some(0)).is_err());
    }
}
