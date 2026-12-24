//! The JSON-RPC body of a call, read for the gate of the helper and of the browser core: the tool a `tools/call` names.
//! It reads the decoded bytes the executor is about to send (`GateInput::body`), never a second
//! decode, so what is checked is what is sent. A gate rule on a tool must never be skipped
//! because the body could not be read. For an `mcp_http` call ([`tool`]) a body that cannot be
//! read exactly is refused before the gate. For any other kind ([`tool_if_any`]) it is refused
//! when some server could take it for a tool call, and else adds no tool: an ordinary API's
//! arrays, text and files go through.
//!
//! | Body of a `POST` | Answer |
//! |---|---|
//! | none | no tool (nothing for the upstream to call) |
//! | over [`MAX_BODY`] (the transfer cap, at least what the executor will send) | refused, cause `body_size` |
//! | not UTF-8, not JSON | refused, cause `body_json` |
//! | an array (a batch) | refused, cause `body_batch` |
//! | not an object | refused, cause `body_shape` |
//! | a key twice in the message or in `params` | refused, cause `body_duplicate_key` |
//! | `method`, `params` or `name` in other letter case, which some servers read as the key | refused, cause `body_key` |
//! | `tools/call` without a string `params.name` | refused, cause `body_tool` |
//! | `tools/call` | its `params.name` |
//! | any other method | no tool |
//!
//! Duplicate keys are refused rather than re-serialised: the bytes sent are the caller's, so the
//! gate and the upstream must read one meaning from them. Nothing of a refused body is echoed.

use bma_broker::Refusal;
use bma_types::Code;
use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};
use serde_json::value::RawValue;

/// The largest body read: the transfer cap (`bma_proto::size::TRANSFER_MAX_BYTES`, held equal by
/// the daemon's tests), which bounds anything the executor can be sent.
pub const MAX_BODY: usize = 40 * 1024 * 1024;

fn refused(cause: &'static str) -> Refusal {
    Refusal::from(Code::BrokerRequestInvalid).with_cause(cause)
}

/// A key and its value, borrowed unparsed. A key with an escape is owned; every value is a slice
/// of the body.
type Member<'a> = (std::borrow::Cow<'a, str>, &'a RawValue);

/// An object's members in order, a key given twice included.
struct Members<'a>(Vec<Member<'a>>);

impl<'de> serde::Deserialize<'de> for Members<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Walk;
        impl<'de> Visitor<'de> for Walk {
            type Value = Members<'de>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Members<'de>, A::Error> {
                let mut members: Vec<Member<'de>> = Vec::new();
                while let Some(key) = map.next_key::<Key<'de>>()? {
                    members.push((key.0, map.next_value()?));
                }
                Ok(Members(members))
            }
        }
        deserializer.deserialize_map(Walk)
    }
}

/// A key, borrowed unless it holds an escape.
struct Key<'a>(std::borrow::Cow<'a, str>);

impl<'de> serde::Deserialize<'de> for Key<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Text;
        impl<'de> Visitor<'de> for Text {
            type Value = Key<'de>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a key")
            }
            fn visit_borrowed_str<E>(self, text: &'de str) -> Result<Key<'de>, E> {
                Ok(Key(std::borrow::Cow::Borrowed(text)))
            }
            fn visit_str<E>(self, text: &str) -> Result<Key<'de>, E> {
                Ok(Key(std::borrow::Cow::Owned(text.to_owned())))
            }
        }
        deserializer.deserialize_str(Text)
    }
}

/// Whether `key` is `name` to a server that ignores letter case, as Go's `encoding/json` does
/// (`paramſ` is `params` to it too).
fn is_key(key: &str, name: &str) -> bool {
    key.to_uppercase() == name.to_uppercase()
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
    let Members(members) = serde_json::from_str(text).map_err(|_| refused("body_json"))?;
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

fn member<'a>(members: &[Member<'a>], key: &str) -> Option<&'a RawValue> {
    members
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| *value)
}

/// The tool a `method` call with the decoded `body` (the bytes about to be sent) names.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID` with the cause of the table.
pub fn tool(method: &str, body: &[u8]) -> Result<Option<String>, Refusal> {
    if method != "POST" || body.is_empty() {
        return Ok(None);
    }
    if body.len() > MAX_BODY {
        return Err(refused("body_size"));
    }
    let body = std::str::from_utf8(body).map_err(|_| refused("body_json"))?;
    let message = members(body, &["method", "params"])?;
    let method: Option<String> = member(&message, "method")
        .map(|raw| serde_json::from_str(raw.get()))
        .transpose()
        .map_err(|_| refused("body_shape"))?;
    if method.as_deref() != Some("tools/call") {
        return Ok(None);
    }
    let params = member(&message, "params").ok_or_else(|| refused("body_tool"))?;
    let params =
        members(params.get(), &["name"]).map_err(|refusal| match refusal.cause.as_deref() {
            Some("body_duplicate_key" | "body_key") => refusal,
            _ => refused("body_tool"),
        })?;
    let name = member(&params, "name").ok_or_else(|| refused("body_tool"))?;
    let name: String = serde_json::from_str(name.get()).map_err(|_| refused("body_tool"))?;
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

/// Whether a server could read a `tools/call` from `body`: a message, or one of a batch, with
/// that `method` in any spelling of the key and also when the key is there twice. Of a text that
/// starts as JSON and is not (a second value after the first, a byte-order mark, UTF-16, a
/// trailing comma), whether that string is in it at all.
fn may_call_a_tool(body: &[u8]) -> bool {
    let calls = |Members(members): Members<'_>| {
        members.iter().any(|(key, value)| {
            is_key(key, "method")
                && serde_json::from_str::<String>(value.get()).is_ok_and(|m| m == "tools/call")
        })
    };
    if let Ok(batch) = serde_json::from_slice::<Vec<&RawValue>>(body) {
        let mut messages = batch.iter().map(|one| serde_json::from_str(one.get()));
        return messages.any(|one| one.is_ok_and(calls));
    }
    if let Ok(message) = serde_json::from_slice(body) {
        return calls(message);
    }
    let text = |b: &u8| b.is_ascii() && *b != 0;
    let shown: Vec<u8> = body.iter().copied().filter(text).collect();
    let starts = shown.iter().find(|b| !b.is_ascii_whitespace());
    let needle = b"\"tools/call\"";
    matches!(starts, Some(b'{' | b'['))
        && unescaped(&shown)
            .windows(needle.len())
            .any(|at| at == needle)
}

/// `text` with JSON's `\/` and `\uXXXX` of an ASCII character resolved. Every other escape stays
/// as written, so a quote inside a string is not taken for its end.
fn unescaped(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text;
    while let [first, after @ ..] = rest {
        let code = |hex: &[u8]| u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok();
        rest = match (first, after) {
            (b'\\', [b'/', after @ ..]) => {
                out.push(b'/');
                after
            }
            (b'\\', [b'u', b'0', b'0', a, b, after @ ..])
                if code(&[*a, *b]).is_some_and(|c| c.is_ascii_graphic() && c != b'"') =>
            {
                out.extend(code(&[*a, *b]));
                after
            }
            (b'\\', [escaped, after @ ..]) => {
                out.extend([b'\\', *escaped]);
                after
            }
            _ => {
                out.push(*first);
                after
            }
        };
    }
    out
}
