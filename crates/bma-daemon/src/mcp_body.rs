//! The JSON-RPC body of an `mcp_http` call, read once by the helper for its gate: the tool a
//! `tools/call` names. A gate rule on a tool must never be skipped because the helper could not
//! read the body, so a body the helper cannot read exactly is refused before the gate.
//!
//! | Body of a `POST` | Answer |
//! |---|---|
//! | none | no tool (nothing for the upstream to call) |
//! | over [`MAX_BODY`] (the transfer cap, at least what the executor will send) | refused, cause `body_size` |
//! | not base64url, not JSON | refused, cause `body_json` |
//! | an array (a batch) | refused, cause `body_batch` |
//! | not an object | refused, cause `body_shape` |
//! | a key twice in the message or in `params` | refused, cause `body_duplicate_key` |
//! | `tools/call` without a string `params.name` | refused, cause `body_tool` |
//! | `tools/call` | its `params.name` |
//! | any other method | no tool |
//!
//! Duplicate keys are refused rather than re-serialised: the bytes sent are the caller's, so the
//! gate and the upstream must read one meaning from them. Nothing of a refused body is echoed.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_broker::Refusal;
use bma_proto::size::TRANSFER_MAX_BYTES;
use bma_types::Code;
use serde::de::{Deserializer, MapAccess, Visitor};
use serde_json::Value;
use serde_json::value::RawValue;

/// The largest body read: the transfer cap, which bounds anything the executor can be sent.
pub const MAX_BODY: usize = TRANSFER_MAX_BYTES;

fn refused(cause: &'static str) -> Refusal {
    Refusal::from(Code::BrokerRequestInvalid).with_cause(cause)
}

/// An object's members in order, values unparsed; `None` for a key given twice.
struct Members(Option<Vec<(String, Box<RawValue>)>>);

impl<'de> serde::Deserialize<'de> for Members {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Walk;
        impl<'de> Visitor<'de> for Walk {
            type Value = Members;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Members, A::Error> {
                let mut members: Vec<(String, Box<RawValue>)> = Vec::new();
                let mut twice = false;
                while let Some((key, value)) = map.next_entry::<String, Box<RawValue>>()? {
                    twice |= members.iter().any(|(seen, _)| *seen == key);
                    members.push((key, value));
                }
                Ok(Members((!twice).then_some(members)))
            }
        }
        deserializer.deserialize_map(Walk)
    }
}

fn members(text: &str) -> Result<Vec<(String, Box<RawValue>)>, Refusal> {
    let first = text.trim_start().as_bytes().first().copied();
    match first {
        Some(b'[') => return Err(refused("body_batch")),
        Some(b'{') => {}
        Some(_) if serde_json::from_str::<Value>(text).is_ok() => {
            return Err(refused("body_shape"));
        }
        _ => return Err(refused("body_json")),
    }
    let parsed: Members = serde_json::from_str(text).map_err(|_| refused("body_json"))?;
    parsed.0.ok_or_else(|| refused("body_duplicate_key"))
}

fn member<'a>(members: &'a [(String, Box<RawValue>)], key: &str) -> Option<&'a RawValue> {
    members
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| &**value)
}

/// The tool of an `mcp_http` kind request (`{ method, url, headers, body_b64 }`).
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID` with the cause of the table.
pub fn tool(request: &Value) -> Result<Option<String>, Refusal> {
    if request.get("method").and_then(Value::as_str) != Some("POST") {
        return Ok(None);
    }
    let text = match request.get("body_b64") {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(text)) => text,
        Some(_) => return Err(refused("body_json")),
    };
    if text.len() > MAX_BODY.div_ceil(3) * 4 {
        return Err(refused("body_size"));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(text.as_bytes())
        .map_err(|_| refused("body_json"))?;
    let body = std::str::from_utf8(&bytes).map_err(|_| refused("body_json"))?;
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
