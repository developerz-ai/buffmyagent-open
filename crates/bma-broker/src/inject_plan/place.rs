//! Writing rendered values at their [`Position`]s, each encoded for its position. A value that
//! cannot go there is refused, never stripped or rewritten; the refusal names the position and
//! never carries the value.

use bma_types::Code;
use zeroize::Zeroizing;

use super::json_splice::splice;
use super::parts::{QueryPair, RequestParts, essence, form_pairs, percent_decode};
use super::position::Position;
use crate::error::Refusal;
use crate::forms::percent_encode;

/// Writes every rule's value at its position, in rule order; the values of one body in one pass
/// over it. A refusal names the position in `meta.position`. `SqlLogin` is not a request
/// position and is refused.
pub(crate) fn place(
    parts: &mut RequestParts,
    writes: &[(Position, Zeroizing<Vec<u8>>)],
) -> Result<(), Refusal> {
    let mut in_json: Vec<(&str, &[u8])> = Vec::new();
    let mut in_form: Vec<(&str, &[u8])> = Vec::new();
    for (position, value) in writes {
        let placed = match position {
            Position::Header(name) => header(parts, name, value),
            Position::Query(name) => query(parts, name, value),
            Position::Path(index) => path(parts, *index, value),
            Position::Json(pointer) => {
                in_json.push((pointer, value));
                Ok(())
            }
            Position::Form(name) => {
                in_form.push((name, value));
                Ok(())
            }
            Position::SqlLogin => Err(Code::SecretFormatUnsupported),
        };
        placed.map_err(|code| refuse(code, position))?;
    }
    if parts.body.is_none()
        && let Some((position, _)) = writes.iter().find(|(position, _)| position.in_body())
    {
        // The vault's test call is a `GET`: a form with such a rule cannot be tested by one.
        return Err(refuse(Code::BrokerRequestInvalid, position)
            .with_cause("a rule writes into the request body and there is none"));
    }
    if !in_json.is_empty() {
        json(parts, &in_json)
            .map_err(|(at, code)| refuse(code, &Position::Json(in_json[at].0.to_owned())))?;
    }
    if !in_form.is_empty() {
        form(parts, &in_form)
            .map_err(|(at, code)| refuse(code, &Position::Form(in_form[at].0.to_owned())))?;
    }
    Ok(())
}

fn refuse(code: Code, position: &Position) -> Refusal {
    Refusal::from(code).with_meta("position", position.to_string())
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

/// The body the rules of one kind write, or the refusal: `X_BROKER_REQUEST_INVALID` for none, or
/// one of another media type.
fn body_of(parts: &mut RequestParts, json: bool) -> Result<&mut Zeroizing<Vec<u8>>, Code> {
    let body = parts.body.as_mut().ok_or(Code::BrokerRequestInvalid)?;
    let kind = essence(&body.content_type);
    let fits = if json {
        kind == "application/json" || kind.ends_with("+json")
    } else {
        kind == "application/x-www-form-urlencoded"
    };
    fits.then_some(&mut body.bytes)
        .ok_or(Code::BrokerRequestInvalid)
}

/// Writes every value of `writes` into the JSON body, in one pass (`json_splice.rs`). On a
/// refusal, the index of the write it is about.
fn json(parts: &mut RequestParts, writes: &[(&str, &[u8])]) -> Result<(), (usize, Code)> {
    let bytes = body_of(parts, true).map_err(|code| (0, code))?;
    // The old buffer wipes itself as it is replaced.
    *bytes = splice(bytes, writes)?;
    Ok(())
}

/// Writes every value of `writes` into the form body, in one pass: the first field of a name
/// (compared decoded) is replaced and the others dropped, or the field is appended.
fn form(parts: &mut RequestParts, writes: &[(&str, &[u8])]) -> Result<(), (usize, Code)> {
    let bytes = body_of(parts, false).map_err(|code| (0, code))?;
    let mut fields = Vec::with_capacity(writes.len());
    let mut room = bytes.len();
    for (index, (name, value)) in writes.iter().enumerate() {
        let value = encoded(value).map_err(|code| (index, code))?;
        room += name.len() + value.len() + 2;
        fields.push((*name, value, false));
    }
    let mut out: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(room));
    let mut push = |name: &[u8], value: Option<&[u8]>| {
        if !out.is_empty() {
            out.push(b'&');
        }
        out.extend_from_slice(name);
        if let Some(value) = value {
            out.push(b'=');
            out.extend_from_slice(value);
        }
    };
    for (name, rest) in form_pairs(bytes) {
        let decoded = percent_decode(name);
        let ours = fields.iter_mut().find(|(n, ..)| *decoded == *n.as_bytes());
        match ours {
            None => push(name, rest),
            Some((_, value, placed)) if !*placed => {
                *placed = true;
                push(name, Some(value.as_bytes()));
            }
            Some(_) => {}
        }
    }
    for (name, value, placed) in &fields {
        if !placed {
            push(name.as_bytes(), Some(value.as_bytes()));
        }
    }
    *bytes = out;
    Ok(())
}
