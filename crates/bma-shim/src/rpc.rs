//! JSON-RPC 2.0, only as far as the shim needs it: what kind a client line is, its id as the
//! exact bytes the client sent, and the few answers the shim writes itself.
//!
//! The shim never re-encodes a client's message: the line goes upstream as it came. It re-encodes
//! an answer only to put the client's own id bytes back (an upstream that parses `1.0` answers
//! `1`), and every other value is carried as the JSON text it came as.

use std::collections::BTreeMap;

use bma_broker::json_walk;
use bma_types::Code;
use serde::Deserialize;
use serde::de::IgnoredAny;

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
    /// The id's JSON text, byte for byte as the client sent it.
    pub id: String,
    /// The method.
    pub method: String,
    /// The JSON text of `params`, `null` when absent: the `tools/list` cache key.
    pub params: String,
    /// `params._meta["io.modelcontextprotocol/protocolVersion"]`, when a string.
    pub meta_version: Option<String>,
    /// `params.name` for `tools/call` and `prompts/get`, `params.uri` for `resources/read`.
    pub name: Option<String>,
    /// `params.protocolVersion` of an `initialize`.
    pub offered_version: Option<String>,
}

/// The members of a client's message this shim reads, as JSON text. One that is `null` is absent.
#[derive(Default)]
struct Envelope<'a> {
    id: Option<&'a str>,
    method: Option<&'a str>,
    params: Option<&'a str>,
}

impl<'a> Envelope<'a> {
    /// `None` when one of the three is there twice: which one the hub would read is not ours to
    /// guess.
    fn of(members: Vec<json_walk::Member<'a>>) -> Option<Self> {
        let mut envelope = Self::default();
        let mut seen = [false; 3];
        for (key, value) in members {
            let (at, slot) = match key.as_ref() {
                "id" => (0, &mut envelope.id),
                "method" => (1, &mut envelope.method),
                "params" => (2, &mut envelope.params),
                _ => continue,
            };
            if std::mem::replace(&mut seen[at], true) {
                return None;
            }
            *slot = Some(value).filter(|text| *text != "null");
        }
        Some(envelope)
    }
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
    let line = std::str::from_utf8(line).map_err(|_| Unreadable::NotJson)?;
    let Some(members) = json_walk::members(line) else {
        return Err(match serde_json::from_str::<IgnoredAny>(line) {
            Ok(_) => Unreadable::NotJsonRpc,
            Err(_) => Unreadable::NotJson,
        });
    };
    let envelope = Envelope::of(members).ok_or(Unreadable::NotJsonRpc)?;
    let Some(method) = envelope.method else {
        return match envelope.id {
            Some(_) => Ok(Message::Response),
            None => Err(Unreadable::NotJsonRpc),
        };
    };
    let method: String = serde_json::from_str(method).map_err(|_| Unreadable::NotJsonRpc)?;
    let Some(id) = envelope.id else {
        return Ok(Message::Notification { method });
    };
    let params_text = envelope.params.unwrap_or("null");
    let params: Params = serde_json::from_str(params_text).unwrap_or_default();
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
        params: params_text.to_owned(),
        meta_version,
        name,
        offered_version,
    }))
}

/// Re-stamps an upstream answer with the client's `id`, keeping every other value's bytes. `None`
/// when the body is not one JSON-RPC response object.
pub fn with_id(body: &[u8], id: &str) -> Option<String> {
    let mut fields = fields_of(body)?;
    if !fields.contains_key("result") && !fields.contains_key("error") {
        return None;
    }
    fields.insert("id".into(), id);
    let fields: Vec<String> = fields
        .iter()
        .map(|(key, value)| format!("{}:{value}", serde_json::Value::from(key.as_ref())))
        .collect();
    Some(format!("{{{}}}", fields.join(",")))
}

/// The JSON text of an upstream answer's `result`: what the `tools/list` cache keeps.
pub fn result_of(body: &[u8]) -> Option<String> {
    fields_of(body)?.remove("result").map(str::to_owned)
}

/// The members of an upstream answer. Of a key given twice the last counts, as for the client.
fn fields_of(body: &[u8]) -> Option<BTreeMap<std::borrow::Cow<'_, str>, &str>> {
    let members = json_walk::members(std::str::from_utf8(body).ok()?)?;
    Some(members.into_iter().collect())
}

/// `{"jsonrpc":"2.0","id":<id>,"result":<result>}`, both JSON texts.
pub fn result_line(id: &str, result: &str) -> String {
    format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{result}}}")
}

/// An error answer. `refusal` goes in `data.code` when the shim refuses with one of ours.
pub fn error_line(id: Option<&str>, code: i64, message: &str, refusal: Option<Code>) -> String {
    let data = refusal.map(|refusal| serde_json::json!({ "code": refusal.as_str() }));
    let mut error = serde_json::json!({ "code": code, "message": message });
    if let (Some(data), Some(object)) = (data, error.as_object_mut()) {
        object.insert("data".to_owned(), data);
    }
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{}}}",
        id.unwrap_or("null"),
        error
    )
}

/// A `tools/call` result holding one text block: how a refusal reaches a person through a
/// desktop client, which shows tool text and often hides protocol errors.
pub fn text_result_line(id: &str, text: &str, is_error: bool) -> String {
    let result = serde_json::json!({
        "content": [{ "type": "text", "text": text }],
        "isError": is_error,
    });
    result_line(id, &result.to_string())
}

#[cfg(test)]
mod tests {
    use super::{Message, Unreadable, classify, result_of, with_id};

    #[test]
    fn a_line_is_a_request_a_notification_a_response_or_refused() {
        let kind = |line: &str| match classify(line.as_bytes()) {
            Ok(Message::Request(request)) => format!("{} {}", request.id, request.params),
            Ok(Message::Notification { method }) => method,
            Ok(Message::Response) => "response".to_owned(),
            Err(Unreadable::NotJson) => "not json".to_owned(),
            Err(Unreadable::NotJsonRpc) => "not json-rpc".to_owned(),
        };
        for (line, expected) in [
            (
                r#"{"id": 1.50 ,"method":"m","params": { "a" : 1 } }"#,
                r#"1.50 { "a" : 1 }"#,
            ),
            (r#"{"id":"x","method":"m"}"#, r#""x" null"#),
            (r#"{"\u0069d":7,"method":"m","params":null}"#, "7 null"),
            (r#"{"id":null,"method":"m"}"#, "m"),
            (r#"{"method":"m"}"#, "m"),
            (r#"{"id":1,"result":{}}"#, "response"),
            (r#"{"id":null,"result":{}}"#, "not json-rpc"),
            (r#"{"id":1,"method":5}"#, "not json-rpc"),
            (r#"{"id":1,"id":2,"method":"m"}"#, "not json-rpc"),
            (r#"{"method":"m","method":"n"}"#, "not json-rpc"),
            (r#"[{"id":1,"method":"m"}]"#, "not json-rpc"),
            (r#"{"id":1,"method":"m"}{}"#, "not json"),
            ("", "not json"),
        ] {
            assert_eq!(kind(line), expected, "{line}");
        }
    }

    #[test]
    fn an_answer_keeps_every_value_but_the_id() {
        let answer = br#"{"jsonrpc":"2.0","id":1,"result": {"n":1.0, "n":2} }"#;
        assert_eq!(
            with_id(answer, "1.0").unwrap(),
            r#"{"id":1.0,"jsonrpc":"2.0","result":{"n":1.0, "n":2}}"#
        );
        assert_eq!(result_of(answer).unwrap(), r#"{"n":1.0, "n":2}"#);
        for other in ["{}", "[]", "1", "", r#"{"id":1}"#] {
            assert_eq!(with_id(other.as_bytes(), "1"), None, "{other}");
        }
    }
}
