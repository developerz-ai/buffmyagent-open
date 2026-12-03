//! JSON-RPC 2.0, only as far as the shim needs it: what kind a client line is, its id as the
//! exact bytes the client sent, and the few answers the shim writes itself.
//!
//! The shim never re-encodes a client's message: the line goes upstream as it came. It re-encodes
//! an answer only to put the client's own id bytes back (an upstream that parses `1.0` answers
//! `1`), and every other value is carried as raw JSON.

use std::collections::BTreeMap;

use bma_types::Code;
use serde::Deserialize;
use serde_json::value::RawValue;

/// JSON-RPC error codes the shim answers with.
pub mod codes {
    /// Not JSON.
    pub const PARSE_ERROR: i64 = -32700;
    /// JSON, but not a JSON-RPC message, or a line past the cap.
    pub const INVALID_REQUEST: i64 = -32600;
    /// The upstream could not be reached or answered something that is not JSON-RPC.
    pub const INTERNAL_ERROR: i64 = -32603;
    /// Signed out, or the sign-in was refused twice. Server-defined range.
    pub const SIGNED_OUT: i64 = -32001;
}

/// The meta key a modern request names its protocol version under.
pub const META_PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";

/// What one client line is.
#[derive(Debug)]
pub enum Message {
    /// Has a method and an id: answered with one line.
    Request(Request),
    /// Has a method and no id: answered with nothing.
    Notification {
        /// The method.
        method: String,
    },
    /// A response to something the server asked. The six-tool surface asks nothing, so the shim
    /// forwards it and expects no answer.
    Response,
}

/// A request, with what the transport mirrors into headers.
#[derive(Debug)]
pub struct Request {
    /// The id, byte for byte as the client sent it.
    pub id: Box<RawValue>,
    /// The method.
    pub method: String,
    /// `params` as raw JSON, `null` when absent: the `tools/list` cache key.
    pub params: Box<RawValue>,
    /// `params._meta["io.modelcontextprotocol/protocolVersion"]`, when a string.
    pub meta_version: Option<String>,
    /// `params.name` for `tools/call` and `prompts/get`, `params.uri` for `resources/read`.
    pub name: Option<String>,
    /// `params.protocolVersion` of an `initialize`.
    pub offered_version: Option<String>,
}

#[derive(Deserialize)]
struct Envelope<'a> {
    #[serde(borrow, default)]
    id: Option<&'a RawValue>,
    #[serde(default)]
    method: Option<String>,
    #[serde(borrow, default)]
    params: Option<&'a RawValue>,
}

#[derive(Deserialize, Default)]
struct Params {
    #[serde(default, rename = "_meta")]
    meta: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(default)]
    name: Option<serde_json::Value>,
    #[serde(default)]
    uri: Option<serde_json::Value>,
    #[serde(default, rename = "protocolVersion")]
    protocol_version: Option<serde_json::Value>,
}

/// Why a line is not a message: answered with the code, `id: null`.
#[derive(Debug, PartialEq, Eq)]
pub enum Unreadable {
    /// [`codes::PARSE_ERROR`].
    NotJson,
    /// [`codes::INVALID_REQUEST`].
    NotJsonRpc,
}

/// Classifies one line. A batch (a JSON array) is not part of MCP since 2025-06-18: refused.
pub fn classify(line: &[u8]) -> Result<Message, Unreadable> {
    let first = line.iter().find(|b| !b.is_ascii_whitespace());
    if first.is_some_and(|b| *b != b'{') {
        return match serde_json::from_slice::<serde::de::IgnoredAny>(line) {
            Ok(_) => Err(Unreadable::NotJsonRpc),
            Err(_) => Err(Unreadable::NotJson),
        };
    }
    let envelope: Envelope<'_> = match serde_json::from_slice(line) {
        Ok(envelope) => envelope,
        Err(error) if error.is_data() => return Err(Unreadable::NotJsonRpc),
        Err(_) => return Err(Unreadable::NotJson),
    };
    let Some(method) = envelope.method else {
        return match envelope.id {
            Some(_) => Ok(Message::Response),
            None => Err(Unreadable::NotJsonRpc),
        };
    };
    let Some(id) = envelope.id.filter(|id| id.get() != "null") else {
        return Ok(Message::Notification { method });
    };
    let params_raw = envelope.params.map_or("null", RawValue::get);
    let params: Params = serde_json::from_str(params_raw).unwrap_or_default();
    let text = |value: Option<serde_json::Value>| match value {
        Some(serde_json::Value::String(text)) => Some(text),
        _ => None,
    };
    let meta_version = params
        .meta
        .and_then(|mut meta| meta.remove(META_PROTOCOL_VERSION))
        .and_then(|value| text(Some(value)));
    let name = match method.as_str() {
        "tools/call" | "prompts/get" => text(params.name),
        "resources/read" => text(params.uri),
        _ => None,
    };
    let offered_version = (method == "initialize")
        .then(|| text(params.protocol_version))
        .flatten();
    Ok(Message::Request(Request {
        id: id.to_owned(),
        method,
        params: RawValue::from_string(params_raw.to_owned()).map_err(|_| Unreadable::NotJson)?,
        meta_version,
        name,
        offered_version,
    }))
}

/// Re-stamps an upstream answer with the client's `id`, keeping every other value's bytes. `None`
/// when the body is not one JSON-RPC response object.
pub fn with_id(body: &[u8], id: &RawValue) -> Option<String> {
    let mut fields: BTreeMap<String, Box<RawValue>> = serde_json::from_slice(body).ok()?;
    if !fields.contains_key("result") && !fields.contains_key("error") {
        return None;
    }
    fields.insert("id".to_owned(), id.to_owned());
    serde_json::to_string(&fields).ok()
}

/// The `result` of an upstream answer, raw: what the `tools/list` cache keeps.
pub fn result_of(body: &[u8]) -> Option<Box<RawValue>> {
    let mut fields: BTreeMap<String, Box<RawValue>> = serde_json::from_slice(body).ok()?;
    fields.remove("result")
}

/// `{"jsonrpc":"2.0","id":<id>,"result":<result>}`.
pub fn result_line(id: &RawValue, result: &RawValue) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{}}}",
        id.get(),
        result.get()
    )
}

/// An error answer. `refusal` goes in `data.code` when the shim refuses with one of ours.
pub fn error_line(
    id: Option<&RawValue>,
    code: i64,
    message: &str,
    refusal: Option<Code>,
) -> String {
    let data = refusal.map(|refusal| serde_json::json!({ "code": refusal.as_str() }));
    let mut error = serde_json::json!({ "code": code, "message": message });
    if let (Some(data), Some(object)) = (data, error.as_object_mut()) {
        object.insert("data".to_owned(), data);
    }
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{}}}",
        id.map_or("null", RawValue::get),
        error
    )
}

/// A `tools/call` result holding one text block: how a refusal reaches a person through a
/// desktop client, which shows tool text and often hides protocol errors.
pub fn text_result_line(id: &RawValue, text: &str, is_error: bool) -> String {
    let result = serde_json::json!({
        "content": [{ "type": "text", "text": text }],
        "isError": is_error,
    });
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{}}}",
        id.get(),
        result
    )
}

/// A raw JSON value from text the shim wrote itself.
pub fn raw(text: String) -> Option<Box<RawValue>> {
    RawValue::from_string(text).ok()
}
