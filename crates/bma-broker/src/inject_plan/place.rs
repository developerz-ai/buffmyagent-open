//! Writing one rendered value at its [`Position`], encoded for that position. A value that
//! cannot go there is refused, never stripped or rewritten; the refusal names the position and
//! never carries the value.

use bma_types::Code;
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use super::parts::{QueryPair, RequestParts, essence, percent_decode};
use super::position::Position;
use crate::error::Refusal;
use crate::forms::percent_encode;

/// Writes `value` at `position`. `SqlLogin` is not a request position and is refused.
pub(crate) fn place(
    parts: &mut RequestParts,
    position: &Position,
    value: &[u8],
) -> Result<(), Refusal> {
    let refuse = |code: Code| Refusal::from(code).with_meta("position", position.to_string());
    match position {
        Position::Header(name) => header(parts, name, value).map_err(refuse),
        Position::Query(name) => query(parts, name, value).map_err(refuse),
        Position::Path(index) => path(parts, *index, value).map_err(refuse),
        Position::Json(pointer) => json(parts, pointer, value).map_err(refuse),
        Position::Form(name) => form(parts, name, value).map_err(refuse),
        Position::SqlLogin => Err(refuse(Code::SecretFormatUnsupported)),
    }
}

/// True for a header value we send: visible ASCII and inner spaces, not empty. CR, LF, NUL,
/// other controls and non-ASCII bytes are refused.
pub(crate) fn header_safe(value: &[u8]) -> bool {
    !value.is_empty()
        && value.iter().all(|b| (0x20..0x7f).contains(b))
        && value.first() != Some(&b' ')
        && value.last() != Some(&b' ')
}

fn header(parts: &mut RequestParts, name: &str, value: &[u8]) -> Result<(), Code> {
    if !header_safe(value) {
        return Err(Code::SecretFormatUnsupported);
    }
    let text = Zeroizing::new(String::from_utf8_lossy(value).into_owned());
    parts.headers.retain(|(present, _)| present != name);
    parts.headers.push((name.to_owned(), text));
    Ok(())
}

fn encoded(value: &[u8]) -> Result<Zeroizing<String>, Code> {
    let form = percent_encode(value, true);
    std::str::from_utf8(&form)
        .map(|text| Zeroizing::new(text.to_owned()))
        .map_err(|_| Code::SecretFormatUnsupported)
}

/// Replaces the first pair called `name` (compared decoded) and drops the others, or appends.
fn query(parts: &mut RequestParts, name: &str, value: &[u8]) -> Result<(), Code> {
    let value = encoded(value)?;
    let pairs = parts.query_mut();
    let same = |pair: &QueryPair| *percent_decode(pair.name.as_bytes()) == *name.as_bytes();
    let first = pairs.iter().position(same);
    let mut at = 0;
    pairs.retain(|pair| {
        let keep = !same(pair) || Some(at) == first;
        at += 1;
        keep
    });
    let pair = QueryPair {
        name: name.to_owned(),
        value: Some(value),
    };
    match first {
        Some(index) => pairs[index] = pair,
        None => pairs.push(pair),
    }
    Ok(())
}

fn path(parts: &mut RequestParts, index: u16, value: &[u8]) -> Result<(), Code> {
    if matches!(value, b"" | b"." | b"..") {
        return Err(Code::SecretFormatUnsupported);
    }
    let value = encoded(value)?;
    let slot = parts
        .segments_mut()
        .get_mut(usize::from(index))
        .ok_or(Code::BrokerRequestInvalid)?;
    *slot = value;
    Ok(())
}

fn body_of(parts: &mut RequestParts, json: bool) -> Result<&mut Vec<u8>, Code> {
    let body = parts.body.as_mut().ok_or(Code::BrokerRequestInvalid)?;
    let kind = essence(&body.content_type);
    let fits = if json {
        kind == "application/json" || kind.ends_with("+json")
    } else {
        kind == "application/x-www-form-urlencoded"
    };
    if !fits {
        return Err(Code::BrokerRequestInvalid);
    }
    Ok(&mut body.bytes)
}

/// Sets one string. The pointer must exist, or name a new member of an existing object.
fn json(parts: &mut RequestParts, pointer: &str, value: &[u8]) -> Result<(), Code> {
    let text = Zeroizing::new(
        std::str::from_utf8(value)
            .map_err(|_| Code::SecretFormatUnsupported)?
            .to_owned(),
    );
    let bytes = body_of(parts, true)?;
    let mut doc: Value = serde_json::from_slice(bytes).map_err(|_| Code::BrokerRequestInvalid)?;
    let (parent, last) = pointer.rsplit_once('/').ok_or(Code::BrokerRequestInvalid)?;
    let key = last.replace("~1", "/").replace("~0", "~");
    let slot = match doc.pointer_mut(parent).ok_or(Code::BrokerRequestInvalid)? {
        Value::Object(map) => map.entry(key).or_insert(Value::Null),
        Value::Array(items) => key
            .parse::<usize>()
            .ok()
            .and_then(|at| items.get_mut(at))
            .ok_or(Code::BrokerRequestInvalid)?,
        _ => return Err(Code::BrokerRequestInvalid),
    };
    *slot = Value::String(String::from(text.as_str()));
    // Room for the worst escaping up front, so the buffer holding the secret never moves.
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len() + text.len() * 6 + 16));
    let written = serde_json::to_writer(&mut *out, &doc).map_err(|_| Code::BrokerRequestInvalid);
    if let Some(Value::String(placed)) = doc.pointer_mut(pointer) {
        placed.zeroize();
    }
    written?;
    bytes.zeroize();
    bytes.clear();
    bytes.extend_from_slice(&out);
    Ok(())
}

/// Replaces the first field called `name` (compared decoded) and drops the others, or appends.
fn form(parts: &mut RequestParts, name: &str, value: &[u8]) -> Result<(), Code> {
    let value = encoded(value)?;
    let bytes = body_of(parts, false)?;
    let mut out: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(
        bytes.len() + value.len() + name.len() + 2,
    ));
    let mut placed = false;
    for (field, rest) in super::parts::form_pairs(bytes) {
        let same = *percent_decode(field) == *name.as_bytes();
        if same && placed {
            continue;
        }
        if !out.is_empty() {
            out.push(b'&');
        }
        out.extend_from_slice(field);
        if same {
            out.push(b'=');
            out.extend_from_slice(value.as_bytes());
            placed = true;
        } else if let Some(rest) = rest {
            out.push(b'=');
            out.extend_from_slice(rest);
        }
    }
    if !placed {
        if !out.is_empty() {
            out.push(b'&');
        }
        out.extend_from_slice(name.as_bytes());
        out.push(b'=');
        out.extend_from_slice(value.as_bytes());
    }
    bytes.zeroize();
    bytes.clear();
    bytes.extend_from_slice(&out);
    Ok(())
}
