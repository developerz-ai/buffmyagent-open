//! Streamed JSON navigation over a [`Cursor`]: skip a value, read a key, find the value at a
//! pointer. Nothing is loaded whole; a skipped value is scanned a chunk at a time.

use bma_capability::Refusal;
use bma_types::Code;

use crate::scan::Samples;
use crate::source::Cursor;

/// The longest object key compared against a pointer token.
const KEY_MAX: usize = 4096;
/// Bracket depth past which a value is refused.
const DEPTH_MAX: u32 = 4096;

/// The answer for a body that is not JSON where the pointer goes.
pub(crate) fn not_json() -> Refusal {
    Refusal::from(Code::BrokerRequestInvalid).with_cause("the handle is not JSON at this pointer")
}

/// The answer for a pointer that names nothing.
pub(crate) fn no_value() -> Refusal {
    Refusal::from(Code::BrokerRequestInvalid).with_cause("no value at this pointer")
}

/// Moves past whitespace and says what is next.
pub(crate) fn skip_ws(c: &mut Cursor<'_, '_>) -> Result<Option<u8>, Refusal> {
    loop {
        let (moved, next) = {
            let slice = c.slice()?;
            match slice.iter().position(|b| !b.is_ascii_whitespace()) {
                Some(at) => (at, Some(slice[at])),
                None if slice.is_empty() => (0, None),
                None => (slice.len(), Some(b' ')),
            }
        };
        c.pos += moved as u64;
        match next {
            Some(b' ') => {}
            other => return Ok(other),
        }
    }
}

#[derive(Default)]
struct Skip {
    depth: u32,
    in_string: bool,
    escape: bool,
    started: bool,
}

/// Moves past the value at the cursor.
pub(crate) fn skip_value(c: &mut Cursor<'_, '_>) -> Result<(), Refusal> {
    let mut state = Skip::default();
    let scalar = !matches!(c.peek()?, Some(b'"' | b'{' | b'['));
    loop {
        let (used, done) = {
            let slice = c.slice()?;
            if slice.is_empty() {
                // A scalar may end at the end of the body; anything else is cut.
                return if scalar && state.started {
                    Ok(())
                } else {
                    Err(not_json())
                };
            }
            if scalar {
                scalar_end(slice, &mut state)?
            } else {
                nested_end(slice, &mut state)?
            }
        };
        c.pos += used as u64;
        if done {
            return Ok(());
        }
    }
}

fn scalar_end(slice: &[u8], state: &mut Skip) -> Result<(usize, bool), Refusal> {
    match slice
        .iter()
        .position(|b| matches!(b, b',' | b']' | b'}' | b':') || b.is_ascii_whitespace())
    {
        Some(0) if !state.started => Err(not_json()),
        Some(at) => Ok((at, true)),
        None => {
            state.started = true;
            Ok((slice.len(), false))
        }
    }
}

fn nested_end(slice: &[u8], state: &mut Skip) -> Result<(usize, bool), Refusal> {
    for (at, &byte) in slice.iter().enumerate() {
        if state.in_string {
            if state.escape {
                state.escape = false;
            } else if byte == b'\\' {
                state.escape = true;
            } else if byte == b'"' {
                state.in_string = false;
                if state.depth == 0 {
                    return Ok((at + 1, true));
                }
            }
            continue;
        }
        match byte {
            b'"' => state.in_string = true,
            b'{' | b'[' => {
                state.depth += 1;
                if state.depth > DEPTH_MAX {
                    return Err(not_json());
                }
            }
            b'}' | b']' => {
                state.depth = state.depth.checked_sub(1).ok_or_else(not_json)?;
                if state.depth == 0 {
                    return Ok((at + 1, true));
                }
            }
            _ => {}
        }
    }
    Ok((slice.len(), false))
}

/// Reads the string at the cursor as an object key. `None` when it is longer than any pointer
/// token could be (it is still skipped).
fn read_key(c: &mut Cursor<'_, '_>) -> Result<Option<String>, Refusal> {
    let start = c.pos;
    skip_value(c)?;
    let len = c.pos - start;
    if len > KEY_MAX as u64 {
        return Ok(None);
    }
    let raw = c.src.read(start, len)?;
    serde_json::from_slice::<String>(&raw)
        .map(Some)
        .map_err(|_| not_json())
}

fn expect(c: &mut Cursor<'_, '_>, byte: u8) -> Result<(), Refusal> {
    if skip_ws(c)? == Some(byte) {
        c.pos += 1;
        Ok(())
    } else {
        Err(not_json())
    }
}

/// Parses a JSON pointer (RFC 6901) into its tokens.
pub(crate) fn pointer_tokens(pointer: &str) -> Result<Vec<String>, Refusal> {
    let invalid =
        || Refusal::from(Code::BrokerRequestInvalid).with_cause("pointer is not a JSON pointer");
    if pointer.is_empty() {
        return Ok(Vec::new());
    }
    let rest = pointer.strip_prefix('/').ok_or_else(invalid)?;
    let tokens: Vec<String> = rest
        .split('/')
        .map(|token| token.replace("~1", "/").replace("~0", "~"))
        .collect();
    if pointer.len() > 1024 || tokens.len() > 64 {
        return Err(invalid());
    }
    Ok(tokens)
}

fn array_index(token: &str) -> Option<u64> {
    let canonical = token == "0" || (!token.starts_with('0') && !token.is_empty());
    (canonical && token.bytes().all(|b| b.is_ascii_digit()))
        .then(|| token.parse().ok())
        .flatten()
}

/// Moves the cursor (inside an array, just past `[`, or at a sampled element) to element `index`.
/// `samples` are used only for the body's top-level array.
pub(crate) fn seek_element(
    c: &mut Cursor<'_, '_>,
    index: u64,
    samples: Option<&Samples>,
) -> Result<bool, Refusal> {
    let mut at = 0;
    match samples.and_then(|samples| samples.at_or_before(index)) {
        Some((sampled, offset)) => {
            at = sampled;
            c.pos = offset;
        }
        None => {
            c.pos += 1;
            if matches!(skip_ws(c)?, Some(b']') | None) {
                return Ok(false);
            }
        }
    }
    while at < index {
        skip_value(c)?;
        match skip_ws(c)? {
            Some(b',') => c.pos += 1,
            Some(b']') => return Ok(false),
            _ => return Err(not_json()),
        }
        skip_ws(c)?;
        at += 1;
    }
    Ok(true)
}

/// Moves the cursor to the value at `tokens`. `elements` are the top-level array's samples.
pub(crate) fn seek_pointer(
    c: &mut Cursor<'_, '_>,
    tokens: &[String],
    elements: &Samples,
) -> Result<(), Refusal> {
    c.pos = 0;
    skip_ws(c)?.ok_or_else(not_json)?;
    for (depth, token) in tokens.iter().enumerate() {
        match c.peek()? {
            Some(b'{') => seek_key(c, token)?,
            Some(b'[') => {
                let index = array_index(token).ok_or_else(no_value)?;
                let samples = (depth == 0).then_some(elements);
                if !seek_element(c, index, samples)? {
                    return Err(no_value());
                }
            }
            _ => return Err(no_value()),
        }
    }
    Ok(())
}

fn seek_key(c: &mut Cursor<'_, '_>, token: &str) -> Result<(), Refusal> {
    c.pos += 1;
    loop {
        match skip_ws(c)? {
            Some(b'"') => {}
            Some(b'}') => return Err(no_value()),
            _ => return Err(not_json()),
        }
        let key = read_key(c)?;
        expect(c, b':')?;
        skip_ws(c)?;
        if key.as_deref() == Some(token) {
            return Ok(());
        }
        skip_value(c)?;
        match skip_ws(c)? {
            Some(b',') => c.pos += 1,
            Some(b'}') => return Err(no_value()),
            _ => return Err(not_json()),
        }
    }
}
