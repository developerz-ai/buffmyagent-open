//! RFC 8785, the JSON Canonicalization Scheme: one serializer over [`Json`].
//!
//! Keys are sorted by UTF-16 code units, numbers are written by the ECMAScript rule
//! ([`crate::number`]), strings use the minimal escapes. The acceptance checks of each profile
//! (integers only in a request, the safe range in MCP arguments) sit in front of it.

use std::cmp::Ordering;

use crate::fault::Fault;
use crate::number::format_number;
use crate::path::Path;

/// How many arrays and objects may stand inside each other. Past it a hostile document would
/// exhaust the stack, which aborts instead of refusing.
pub const MAX_DEPTH: usize = 512;
/// Why a value past [`MAX_DEPTH`] is refused.
pub(crate) const TOO_DEEP: &str = "JSON nesting too deep";

/// A JSON value. An object keeps its members in the order they were added; the serializer sorts
/// them, and a key present twice is refused.
#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A double, as ECMAScript holds every JSON number.
    Number(f64),
    /// A string. A Rust string holds no lone surrogate; the reader refuses one.
    String(String),
    /// An array, in order.
    Array(Vec<Json>),
    /// An object, members in insertion order.
    Object(Vec<(String, Json)>),
}

/// Orders two strings by their UTF-16 code units, which is the order RFC 8785 sorts keys in.
#[must_use]
pub fn utf16_order(left: &str, right: &str) -> Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

/// The canonical text of a JSON value. `field` names the value in a refusal.
///
/// # Errors
///
/// A number that is not finite, a key present twice in one object, or nesting deeper than
/// [`MAX_DEPTH`].
pub fn canonicalize(value: &Json, field: &str) -> Result<String, Fault> {
    let mut out = String::new();
    canonicalize_into(value, field, &mut out)?;
    Ok(out)
}

/// Appends the canonical text of a JSON value to `out`, so a caller can hand in a buffer it
/// sized and wipes itself. On a refusal `out` holds a partial text, which the caller discards.
///
/// # Errors
///
/// As [`canonicalize`].
pub fn canonicalize_into(value: &Json, field: &str, out: &mut String) -> Result<(), Fault> {
    serialize(value, &Path::Root(field), 0, out)
}

/// The canonical bytes of a JSON value, UTF-8 with no byte order mark: what is hashed.
///
/// # Errors
///
/// As [`canonicalize`].
pub fn canonicalize_to_bytes(value: &Json, field: &str) -> Result<Vec<u8>, Fault> {
    canonicalize(value, field).map(String::into_bytes)
}

fn serialize(value: &Json, path: &Path<'_>, depth: usize, out: &mut String) -> Result<(), Fault> {
    if depth >= MAX_DEPTH && matches!(value, Json::Array(_) | Json::Object(_)) {
        return Err(path.fault(TOO_DEEP));
    }
    match value {
        Json::Null => out.push_str("null"),
        Json::Bool(true) => out.push_str("true"),
        Json::Bool(false) => out.push_str("false"),
        Json::Number(number) => match format_number(*number) {
            Some(text) => out.push_str(&text),
            None => return Err(path.fault("number is not finite")),
        },
        Json::String(text) => write_string(text, out),
        Json::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                serialize(item, &Path::Index(path, index), depth + 1, out)?;
            }
            out.push(']');
        }
        Json::Object(members) => {
            let mut sorted: Vec<&(String, Json)> = members.iter().collect();
            sorted.sort_by(|(left, _), (right, _)| utf16_order(left, right));
            out.push('{');
            for (index, (key, member)) in sorted.iter().enumerate() {
                if index > 0 {
                    if sorted[index - 1].0 == *key {
                        return Err(path.fault("duplicate key"));
                    }
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                serialize(member, &Path::Key(path, key), depth + 1, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// RFC 8785 section 3.2.2.2: the short escapes, `\u00xx` for other controls, the rest as is.
fn write_string(text: &str, out: &mut String) {
    out.push('"');
    for char in text.chars() {
        match char {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            control if u32::from(control) < 0x20 => {
                let unit = u32::from(control) as usize;
                out.push_str("\\u00");
                out.push(char::from(HEX[unit >> 4]));
                out.push(char::from(HEX[unit & 0xf]));
            }
            other => out.push(other),
        }
    }
    out.push('"');
}
