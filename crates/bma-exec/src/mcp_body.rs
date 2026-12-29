//! The JSON-RPC body of a call, read for the gate of the helper and of the browser core: the tool a `tools/call` names.
//! It reads the bytes the executor is about to send (`GateInput::body`), so what is checked is
//! what is sent, and what a server makes of them when their headers say they are encoded
//! ([`crate::body_encoding`]). A gate rule on a tool must never be skipped
//! because the body could not be read. For an `mcp_http` call ([`tool`]) a body that cannot be
//! read exactly is refused before the gate. For any other kind ([`tool_if_any`]) it is refused
//! when some server could take it for a tool call and a rule asks for the tool, and else adds no
//! tool: an ordinary API's arrays, text and files go through.
//!
//! | Body of a `POST` | Answer |
//! |---|---|
//! | none | no tool (nothing for the upstream to call) |
//! | over [`MAX_BODY`] (the transfer cap, at least what the executor will send) | refused, cause `body_size` |
//! | more than [`MAX_MEMBERS`] members in the message, or in the `params` of a `tools/call` | refused, cause `body_size` |
//! | not UTF-8, not JSON, an object and more after it | refused, cause `body_json` |
//! | what starts with `[` (a batch) | refused, cause `body_batch` |
//! | not an object | refused, cause `body_shape` |
//! | a key twice in the message, or in the `params` of a `tools/call` | refused, cause `body_duplicate_key` |
//! | `method`, `params` or `name` in other letter case, which some servers read as the key | refused, cause `body_key` |
//! | `tools/call` without a string `params.name` | refused, cause `body_tool` |
//! | `tools/call` | its `params.name` |
//! | any other method | no tool |
//!
//! Duplicate keys are refused rather than re-serialised: the bytes sent are the caller's, so the
//! gate and the upstream must read one meaning from them. Nothing of a refused body is echoed.

use bma_broker::Refusal;
use bma_broker::json_walk::{self, Member};
use bma_types::Code;
use serde::de::IgnoredAny;
use serde_json::Deserializer;

/// The largest body read: the transfer cap (`bma_proto::size::TRANSFER_MAX_BYTES`, held equal by
/// the daemon's tests), which bounds anything the executor can be sent.
pub const MAX_BODY: usize = 40 * 1024 * 1024;

/// The most members a message, or the `params` of a `tools/call`, may have. Each is kept, to refuse a key given
/// twice, and a list of the shortest ones takes many times the memory of the body. A message has
/// four, and what a tool is given is one member of `params`, whatever is in it.
pub const MAX_MEMBERS: usize = 1024;

pub(crate) fn refused(cause: &'static str) -> Refusal {
    Refusal::from(Code::BrokerRequestInvalid).with_cause(cause)
}

/// Whether `key` is `name` to a server that ignores letter case, as Go's `encoding/json` does
/// (`paramſ` is `params` to it too). Compared letter by letter: a body can have millions of keys.
fn is_key(key: &str, name: &str) -> bool {
    fn upper(text: &str) -> impl Iterator<Item = char> {
        text.chars().flat_map(char::to_uppercase)
    }
    upper(key).eq(upper(name))
}

/// The members of the object `text`, each key once, and each of `names` spelled exactly.
fn members<'a>(text: &'a str, names: &[&str]) -> Result<Vec<Member<'a>>, Refusal> {
    let first = text.trim_start().as_bytes().first().copied();
    match first {
        Some(b'[') => return Err(refused("body_batch")),
        Some(b'{') => {}
        Some(_) if serde_json::from_str::<IgnoredAny>(text).is_ok() => {
            return Err(refused("body_shape"));
        }
        _ => return Err(refused("body_json")),
    }
    let mut members: Vec<Member<'a>> = Vec::new();
    for member in json_walk::each_member(text).ok_or_else(|| refused("body_json"))? {
        if members.len() == MAX_MEMBERS {
            return Err(refused("body_size"));
        }
        members.push(member.ok_or_else(|| refused("body_json"))?);
    }
    let mut seen = std::collections::HashSet::with_capacity(members.len());
    if !members.iter().all(|(key, _)| seen.insert(key.as_ref())) {
        return Err(refused("body_duplicate_key"));
    }
    let respelled = |key: &str| names.iter().any(|name| key != *name && is_key(key, name));
    if members.iter().any(|(key, _)| respelled(key)) {
        return Err(refused("body_key"));
    }
    Ok(members)
}

fn member<'a>(members: &[Member<'a>], key: &str) -> Option<&'a str> {
    members
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| *value)
}

/// Whether a `method` call with `body` can hold a message: only a `POST` with a body is read.
pub(crate) fn holds_a_message(method: &str, body: &[u8]) -> bool {
    method == "POST" && !body.is_empty()
}

/// The tool a `method` call with the decoded `body` (the bytes about to be sent) names.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID` with the cause of the table.
pub fn tool(method: &str, body: &[u8]) -> Result<Option<String>, Refusal> {
    if !holds_a_message(method, body) {
        return Ok(None);
    }
    if body.len() > MAX_BODY {
        return Err(refused("body_size"));
    }
    let body = std::str::from_utf8(body).map_err(|_| refused("body_json"))?;
    let message = members(body, &["method", "params"])?;
    let method: Option<String> = member(&message, "method")
        .map(serde_json::from_str)
        .transpose()
        .map_err(|_| refused("body_shape"))?;
    if method.as_deref() != Some("tools/call") {
        return Ok(None);
    }
    let params = member(&message, "params").ok_or_else(|| refused("body_tool"))?;
    let params = members(params, &["name"]).map_err(|refusal| match refusal.cause.as_deref() {
        Some("body_duplicate_key" | "body_key" | "body_size") => refusal,
        _ => refused("body_tool"),
    })?;
    let name = member(&params, "name").ok_or_else(|| refused("body_tool"))?;
    let name: String = serde_json::from_str(name).map_err(|_| refused("body_tool"))?;
    Ok(Some(name))
}

/// [`tool`] for a call that is not of kind `mcp_http`, whose body may be anything: one that
/// cannot be read exactly names no tool, unless it [may be a tool call](may_call_a_tool).
///
/// # Errors
///
/// As [`tool`], for a body some server could take for a tool call.
pub fn tool_if_any(method: &str, body: &[u8]) -> Result<Option<String>, Refusal> {
    match tool(method, body) {
        Err(_) if !may_call_a_tool(body) => Ok(None),
        read => read,
    }
}

/// Whether `value`, written into a message at `path`, decides which tool is called: in a tool call
/// (`called`) its `method`, its `params` or their `name`, and in any other message a `method` that
/// makes it one. Each name counts in any letter case; a message of a batch is behind its index.
pub(crate) fn decides_the_tool(path: &[String], value: &[u8], called: bool) -> bool {
    let path = match path {
        [index, message @ ..] if index.bytes().all(|b| b.is_ascii_digit()) => message,
        message => message,
    };
    match path {
        [method] if is_key(method, "method") => called || value == b"tools/call",
        [method, ..] if is_key(method, "method") => called,
        [params] => called && is_key(params, "params"),
        [params, name, ..] => called && is_key(params, "params") && is_key(name, "name"),
        [] => false,
    }
}

/// Whether a server could read a `tools/call` from `body`: from JSON, or from a text that starts
/// like it in UTF-8 or UTF-16 and holds that string anywhere. Readers of such a text differ in the
/// comments, quotes and white space they take, so nothing more is read from it.
fn may_call_a_tool(body: &[u8]) -> bool {
    if let Some(called) = calls_as_json(body) {
        return called;
    }
    let utf16 = |order: fn([u8; 2]) -> u16| {
        let units = body.as_chunks().0.iter().map(move |unit| order(*unit));
        char::decode_utf16(units).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
    };
    let utf8 = || {
        body.utf8_chunks().flat_map(|chunk| {
            let broken = (!chunk.invalid().is_empty()).then_some(char::REPLACEMENT_CHARACTER);
            chunk.valid().chars().chain(broken)
        })
    };
    // Some readers leave out what is no ASCII, others pass over control characters too.
    let ascii = utf8().filter(|c| c.is_ascii() && *c != '\0');
    (starts_as_json(ascii, |c| c.is_ascii_whitespace()) || starts_as_json(utf8(), is_blank))
        && holds_a_call(utf8())
        || [u16::from_le_bytes, u16::from_be_bytes]
            .into_iter()
            .any(|order| starts_as_json(utf16(order), is_blank) && holds_a_call(utf16(order)))
}

/// Whether JSON calls a tool: a message, or one of a batch, with that `method` in any spelling of
/// the key and also when the key is there twice. Values one after another, as in a bulk upload,
/// are each read. `None` for a text that is no JSON, or holds a key that is no string. It keeps no
/// list of what is in the body.
fn calls_as_json(body: &[u8]) -> Option<bool> {
    let text = std::str::from_utf8(body).ok()?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut values = Deserializer::from_str(text).into_iter::<IgnoredAny>();
    let mut start = 0;
    while let Some(value) = values.next() {
        // The first error ends it: the reader would go on, and count lines from the start for each.
        value.ok()?;
        let one = &text[start..values.byte_offset()];
        start = values.byte_offset();
        let batch = json_walk::elements(one).into_iter().flatten();
        for message in batch.chain([one]) {
            for member in json_walk::each_member(message).into_iter().flatten() {
                let (key, value) = member?;
                if is_key(&key, "method")
                    && serde_json::from_str::<String>(value).is_ok_and(|m| m == "tools/call")
                {
                    return Some(true);
                }
            }
        }
    }
    Some(false)
}

/// What the most lenient reader passes over before a value.
fn is_blank(c: char) -> bool {
    c.is_whitespace() || c.is_ascii_control() || matches!(c, '\u{feff}' | '\u{180e}')
}

/// Whether the first character of `text` that is not `blank` opens a JSON object or array, or what
/// lenient readers take before one: a comment, or `)]}'`.
fn starts_as_json(mut text: impl Iterator<Item = char>, blank: fn(char) -> bool) -> bool {
    let first = text.find(|c| !blank(*c));
    matches!(first, Some('{' | '[' | '/' | '#' | ')'))
}

/// Whether `text` holds the string `tools/call` in quotes of either kind. Left out are the
/// characters that are no ASCII, and resolved every escape some reader takes: JSON's, and those of
/// JSON5, `\xXX`, a letter that stands for itself and a line that goes on. An escaped quote stays
/// escaped. Java's readers take a sign and the digits of any script after `\u`: the sign is read,
/// and any character there that is no ASCII counts as a call. So does a `u` behind a backslash and
/// one of Unicode's line ends, which is an escape to a reader that leaves those out.
fn holds_a_call(text: impl Iterator<Item = char> + Clone) -> bool {
    let ends_line = |c: char| matches!(c, '\r' | '\n' | '\u{2028}' | '\u{2029}');
    let mut rest = text.filter(|c| *c != '\0');
    let mut shown: Vec<u8> = Vec::new();
    let show = |shown: &mut Vec<u8>, c: char| shown.extend(u8::try_from(c).ok());
    while let Some(c) = rest.find(char::is_ascii) {
        if c != '\\' {
            show(&mut shown, c);
            continue;
        }
        let Some(escaped) = rest.find(|c| c.is_ascii() || ends_line(*c)) else {
            break;
        };
        let digits = match escaped {
            'u' => 4,
            'x' => 2,
            _ => 0,
        };
        if digits > 0 {
            let code: String = rest.clone().take(digits).collect();
            if !code.is_ascii() {
                return true;
            }
            let code = u8::from_str_radix(&code, 16).map(char::from);
            match code
                .ok()
                .filter(|c| c.is_ascii_graphic() && !matches!(c, '"' | '\''))
            {
                Some(c) => {
                    show(&mut shown, c);
                    rest.nth(digits - 1);
                }
                None => shown.extend([b'\\', if digits == 4 { b'u' } else { b'x' }]),
            }
        } else if ends_line(escaped) {
            if escaped == '\r' && rest.clone().next() == Some('\n') {
                rest.next();
            }
            if !escaped.is_ascii() && rest.clone().find(char::is_ascii) == Some('u') {
                return true;
            }
        } else if escaped == '/' || (escaped.is_ascii_alphabetic() && !"bfnrtv".contains(escaped)) {
            show(&mut shown, escaped);
        } else {
            shown.push(b'\\');
            show(&mut shown, escaped);
        }
    }
    let calls = [b"\"tools/call\"", b"'tools/call'"];
    let mut places = shown.windows(calls[0].len());
    places.any(|at| calls.iter().any(|call| at == *call))
}
