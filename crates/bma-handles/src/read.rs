//! `handle.read` modes. Each answers at most 128 KiB of content and a `next` that is the
//! following call's arguments when more is there. A single line or value over 128 KiB is never
//! cut silently: its first 128 KiB come back with `partial: true` and a `bytes` read for the rest.
//!
//! | Mode | Arguments | Returns |
//! |---|---|---|
//! | `bytes` | `offset`, `len` | `data_b64`: the raw range |
//! | `lines` | `start`, `count` | `lines`: whole lines, without their `\n` |
//! | `pointer` | `pointer`, optional `offset`, `count` for an array | `value` |
//! | `rows` | `start`, `count` | `rows`: each line parsed as JSON |

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_capability::{Json, Refusal};
use bma_types::Code;
use serde_json::{Value, json};

use crate::json::{
    no_value, not_json, pointer_tokens, seek_element, seek_pointer, skip_value, skip_ws,
};
use crate::settings::READ_MAX;
use crate::source::{Cursor, Source};

/// The most lines, rows or array items one read returns.
pub const COUNT_MAX: u64 = 10_000;
const COUNT_DEFAULT: u64 = 100;
const CAP: u64 = READ_MAX as u64;

/// A `handle.read` request, past the handle and project.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mode {
    /// A byte range.
    Bytes { offset: u64, len: u64 },
    /// Whole lines from line `start` (0-based).
    Lines { start: u64, count: Option<u64> },
    /// The value at a JSON pointer, or `count` items of the array there from `offset`.
    Pointer {
        pointer: String,
        offset: Option<u64>,
        count: Option<u64>,
    },
    /// JSON lines from row `start` (0-based).
    Rows { start: u64, count: Option<u64> },
}

/// Answers `mode` from `src`.
pub(crate) fn read(src: &mut Source<'_>, mode: &Mode) -> Result<Json, Refusal> {
    match mode {
        Mode::Bytes { offset, len } => Ok(bytes(src, *offset, *len)?),
        Mode::Lines { start, count } => lines(src, *start, count_of(*count)?, false),
        Mode::Rows { start, count } => lines(src, *start, count_of(*count)?, true),
        Mode::Pointer {
            pointer,
            offset,
            count,
        } => pointer_read(src, pointer, *offset, *count),
    }
}

fn count_of(count: Option<u64>) -> Result<u64, Refusal> {
    match count.unwrap_or(COUNT_DEFAULT) {
        n @ 1..=COUNT_MAX => Ok(n),
        _ => Err(Refusal::from(Code::BrokerRequestInvalid).with_cause("count is 1 to 10000")),
    }
}

fn bytes(src: &mut Source<'_>, offset: u64, len: u64) -> Result<Json, Code> {
    let data = src.read(offset, len)?;
    let end = offset.saturating_add(data.len() as u64);
    let mut answer = obj(
        json!({ "mode": "bytes", "offset": offset, "data_b64": URL_SAFE_NO_PAD.encode(&data) }),
    );
    if end < src.size() {
        answer.insert("next".into(), json!({ "mode": "bytes", "offset": end }));
    }
    Ok(answer)
}

enum End {
    Newline,
    Eof,
    Cut,
}

/// Reads the line at the cursor into `out`, at most `cap` bytes of it.
fn take_line(c: &mut Cursor<'_, '_>, out: &mut Vec<u8>, cap: u64) -> Result<End, Refusal> {
    loop {
        let (used, end) = {
            let slice = c.slice()?;
            if slice.is_empty() {
                return Ok(End::Eof);
            }
            let (body, found) = match slice.iter().position(|&b| b == b'\n') {
                Some(at) => (&slice[..at], true),
                None => (slice, false),
            };
            let room = usize::try_from(cap.saturating_sub(out.len() as u64)).unwrap_or(usize::MAX);
            if body.len() > room {
                out.extend_from_slice(&body[..room]);
                (room, Some(End::Cut))
            } else {
                out.extend_from_slice(body);
                (
                    body.len() + usize::from(found),
                    found.then_some(End::Newline),
                )
            }
        };
        c.pos += used as u64;
        if let Some(end) = end {
            return Ok(end);
        }
    }
}

/// Moves past the line at the cursor. False at the end of the body.
fn skip_line(c: &mut Cursor<'_, '_>) -> Result<bool, Refusal> {
    let start = c.pos;
    loop {
        let (used, found) = {
            let slice = c.slice()?;
            if slice.is_empty() {
                return Ok(c.pos > start);
            }
            match slice.iter().position(|&b| b == b'\n') {
                Some(at) => (at + 1, true),
                None => (slice.len(), false),
            }
        };
        c.pos += used as u64;
        if found {
            return Ok(true);
        }
    }
}

fn lines(src: &mut Source<'_>, start: u64, count: u64, rows: bool) -> Result<Json, Refusal> {
    let (mut line, from) = src
        .entry
        .meta
        .line_starts
        .at_or_before(start)
        .unwrap_or((0, 0));
    let mode = if rows { "rows" } else { "lines" };
    let size = src.size();
    let mut c = Cursor::new(src, from);
    while line < start && skip_line(&mut c)? {
        line += 1;
    }
    let mut out: Vec<Value> = Vec::new();
    let mut used = 0u64;
    let mut answer = obj(json!({ "mode": mode, "start": start }));
    while (out.len() as u64) < count && c.pos < size {
        let at = c.pos;
        let mut text = Vec::new();
        match take_line(&mut c, &mut text, CAP.saturating_sub(used))? {
            End::Cut if out.is_empty() => {
                answer.insert("partial".into(), Value::Bool(true));
                answer.insert(
                    "text".into(),
                    Value::String(String::from_utf8_lossy(&text).into_owned()),
                );
                answer.insert("next".into(), json!({ "mode": "bytes", "offset": c.pos }));
                return Ok(answer);
            }
            End::Cut => {
                c.pos = at;
                break;
            }
            End::Newline | End::Eof => {}
        }
        used += text.len() as u64 + 1;
        out.push(if rows {
            serde_json::from_slice(&text).map_err(|_| {
                Refusal::from(Code::BrokerRequestInvalid).with_cause("a row is not JSON")
            })?
        } else {
            Value::String(String::from_utf8_lossy(&text).into_owned())
        });
    }
    let next = start + out.len() as u64;
    answer.insert(mode.into(), Value::Array(out));
    if c.pos < size {
        answer.insert("next".into(), json!({ "mode": mode, "start": next }));
    }
    Ok(answer)
}

fn pointer_read(
    src: &mut Source<'_>,
    pointer: &str,
    offset: Option<u64>,
    count: Option<u64>,
) -> Result<Json, Refusal> {
    let tokens = pointer_tokens(pointer)?;
    let elements = src.entry.meta.elements.clone();
    let mut c = Cursor::new(src, 0);
    seek_pointer(&mut c, &tokens, &elements)?;
    let mut answer = obj(json!({ "mode": "pointer", "pointer": pointer }));
    if offset.is_none() && count.is_none() {
        let start = c.pos;
        skip_value(&mut c)?;
        let len = c.pos - start;
        if len > CAP {
            let text = c.src.read(start, CAP)?;
            answer.insert("partial".into(), Value::Bool(true));
            answer.insert(
                "text".into(),
                Value::String(String::from_utf8_lossy(&text).into_owned()),
            );
            answer.insert(
                "next".into(),
                json!({ "mode": "bytes", "offset": start + CAP }),
            );
        } else {
            let raw = c.src.read(start, len)?;
            answer.insert(
                "value".into(),
                serde_json::from_slice(&raw).map_err(|_| not_json())?,
            );
        }
        return Ok(answer);
    }
    if c.peek()? != Some(b'[') {
        return Err(no_value());
    }
    let offset = offset.unwrap_or(0);
    let count = count_of(count)?;
    let samples = tokens.is_empty().then_some(&elements);
    let mut items = Vec::new();
    let mut more = seek_element(&mut c, offset, samples)?;
    let mut used = 0;
    while more && (items.len() as u64) < count {
        let start = c.pos;
        skip_value(&mut c)?;
        let len = c.pos - start;
        if used + len > CAP {
            if items.is_empty() {
                let text = c.src.read(start, CAP)?;
                answer.insert("partial".into(), Value::Bool(true));
                answer.insert(
                    "text".into(),
                    Value::String(String::from_utf8_lossy(&text).into_owned()),
                );
                answer.insert(
                    "next".into(),
                    json!({ "mode": "bytes", "offset": start + CAP }),
                );
                return Ok(answer);
            }
            break;
        }
        used += len;
        let raw = c.src.read(start, len)?;
        items.push(serde_json::from_slice::<Value>(&raw).map_err(|_| not_json())?);
        more = match skip_ws(&mut c)? {
            Some(b',') => {
                c.pos += 1;
                skip_ws(&mut c)?;
                true
            }
            Some(b']') => false,
            _ => return Err(not_json()),
        };
    }
    let next = offset + items.len() as u64;
    answer.insert("offset".into(), json!(offset));
    answer.insert("value".into(), Value::Array(items));
    if more {
        answer.insert(
            "next".into(),
            json!({ "mode": "pointer", "pointer": pointer, "offset": next }),
        );
    }
    Ok(answer)
}

fn obj(value: Value) -> Json {
    match value {
        Value::Object(map) => map,
        _ => Json::new(),
    }
}
