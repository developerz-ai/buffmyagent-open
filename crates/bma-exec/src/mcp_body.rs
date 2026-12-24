//! The JSON-RPC body of a call, read for the gate of the helper and of the browser core: the tool a `tools/call` names.
//! It reads the decoded bytes the executor is about to send (`GateInput::body`), never a second
//! decode, so what is checked is what is sent. A gate rule on a tool must never be skipped
//! because the body could not be read: for an `mcp_http` call a body that cannot be
//! read exactly is refused before the gate; for any other kind such a body adds no tool (it is
//! not a JSON-RPC message an MCP server would act on alike).
//!
//! | Body of a `POST` | Answer |
//! |---|---|
//! | none | no tool (nothing for the upstream to call) |
//! | over [`MAX_BODY`] (the transfer cap, at least what the executor will send) | refused, cause `body_size` |
//! | not UTF-8, not JSON | refused, cause `body_json` |
//! | an array (a batch) | refused, cause `body_batch` |
//! | not an object | refused, cause `body_shape` |
//! | a key twice in the message or in `params` | refused, cause `body_duplicate_key` |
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

/// An object's members in order, values borrowed unparsed; `None` for a key given twice. A key
/// with an escape is owned; every value is a slice of the body.
type Member<'a> = (std::borrow::Cow<'a, str>, &'a RawValue);
struct Members<'a>(Option<Vec<Member<'a>>>);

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
                let mut twice = false;
                while let Some(key) = map.next_key::<Key<'de>>()? {
                    let value: &'de RawValue = map.next_value()?;
                    twice |= members.iter().any(|(seen, _)| *seen == key.0);
                    members.push((key.0, value));
                }
                Ok(Members((!twice).then_some(members)))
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

fn members(text: &str) -> Result<Vec<Member<'_>>, Refusal> {
    let first = text.trim_start().as_bytes().first().copied();
    match first {
        Some(b'[') => return Err(refused("body_batch")),
        Some(b'{') => {}
        Some(_) if serde_json::from_str::<IgnoredAny>(text).is_ok() => {
            return Err(refused("body_shape"));
        }
        _ => return Err(refused("body_json")),
    }
    let parsed: Members<'_> = serde_json::from_str(text).map_err(|_| refused("body_json"))?;
    parsed.0.ok_or_else(|| refused("body_duplicate_key"))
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
    let message = members(body)?;
    let method: Option<String> = member(&message, "method")
        .map(|raw| serde_json::from_str(raw.get()))
        .transpose()
        .map_err(|_| refused("body_shape"))?;
    if method.as_deref() != Some("tools/call") {
        return Ok(None);
    }
    let params = member(&message, "params").ok_or_else(|| refused("body_tool"))?;
    let params = members(params.get()).map_err(|refusal| match refusal.cause.as_deref() {
        Some("body_duplicate_key") => refusal,
        _ => refused("body_tool"),
    })?;
    let name = member(&params, "name").ok_or_else(|| refused("body_tool"))?;
    let name: String = serde_json::from_str(name.get()).map_err(|_| refused("body_tool"))?;
    Ok(Some(name))
}
