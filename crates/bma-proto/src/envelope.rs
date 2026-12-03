//! The envelope and the reply. The shapes only: the rules that admit one are in `decode`.

use bma_types::Code;
use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// The protocol name every envelope carries in `p`.
pub const PROTOCOL: &str = "bma.helper";
/// The version this crate speaks. A new field is additive within it; a changed meaning is `2`.
pub const VERSION: u32 = 1;

/// The `p` field: one value, so a frame of another protocol cannot be read as this one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum Protocol {
    /// `"bma.helper"`.
    #[default]
    #[serde(rename = "bma.helper")]
    BmaHelper,
}

/// One message: a node `request`, or a helper `frame`. It never carries `ok`: that is a reply.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(extend("not" = { "required": ["ok"] }))]
pub struct Envelope {
    pub p: Protocol,
    /// The protocol version, 1 or more.
    #[schemars(range(min = 1))]
    pub v: u32,
    /// The message type, a registry name such as `exec` or `hello`.
    #[schemars(regex(pattern = r"^[a-z][a-z0-9_.]{0,63}$"))]
    pub t: String,
    /// The message body. Its shape is the type's.
    pub body: Map<String, Value>,
}

impl Envelope {
    /// A version 1 envelope of type `t` around `body`.
    ///
    /// # Errors
    /// `X_HELPER_UNSUPPORTED` when `body` does not serialize to a JSON object.
    pub fn new<B: Serialize>(t: &str, body: &B) -> Result<Self, Code> {
        Ok(Self {
            p: Protocol::BmaHelper,
            v: VERSION,
            t: t.to_owned(),
            body: object_of(body)?,
        })
    }

    /// The body read as `B`. Unknown fields are ignored unless `B` denies them (`exec` does).
    ///
    /// # Errors
    /// `X_HELPER_UNSUPPORTED` when the body is not a `B`. The body is not echoed.
    pub fn body_as<B: DeserializeOwned>(&self) -> Result<B, Code> {
        serde_json::from_value(Value::Object(self.body.clone()))
            .map_err(|_| Code::HelperUnsupported)
    }
}

/// The answer to a node `request`. `ok: false` carries a `code` and a short `cause`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(extend(
    "if" = { "properties": { "ok": { "const": false } } },
    "then" = { "required": ["code", "cause"] },
    "else" = { "not": { "required": ["code"] } }
))]
pub struct Reply {
    pub p: Protocol,
    #[schemars(range(min = 1))]
    pub v: u32,
    /// `<t>.result` of the request it answers.
    #[schemars(regex(pattern = r"^[a-z][a-z0-9_.]{0,63}\.result$"))]
    pub t: String,
    pub ok: bool,
    /// The refusal code, present exactly when `ok` is false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::schema::code_schema")]
    pub code: Option<Code>,
    /// A short, fixed sentence: never the refused input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 200))]
    pub cause: Option<String>,
    #[serde(default)]
    pub body: Map<String, Value>,
}

impl Reply {
    /// `ok: true` with `body`, answering a request of type `t`.
    ///
    /// # Errors
    /// `X_HELPER_UNSUPPORTED` when `body` does not serialize to a JSON object.
    pub fn ok<B: Serialize>(t: &str, body: &B) -> Result<Self, Code> {
        Ok(Self {
            p: Protocol::BmaHelper,
            v: VERSION,
            t: result_type(t),
            ok: true,
            code: None,
            cause: None,
            body: object_of(body)?,
        })
    }

    /// `ok: false` with `code` and its fixed cause. `t` is the request's type when it is a
    /// registry-shaped name, else `unknown`: a refused name is not echoed beyond that shape.
    #[must_use]
    pub fn refused(t: &str, code: Code) -> Self {
        Self {
            p: Protocol::BmaHelper,
            v: VERSION,
            t: result_type(t),
            ok: false,
            code: Some(code),
            cause: Some(cause_of(code).to_owned()),
            body: Map::new(),
        }
    }
}

/// True for a name shaped like a registry type: lowercase, digits, `_` and `.`, at most 64.
pub(crate) fn is_type_name(t: &str) -> bool {
    let bytes = t.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'.')
}

fn result_type(t: &str) -> String {
    let t = if is_type_name(t) { t } else { "unknown" };
    format!("{t}.result")
}

fn object_of<B: Serialize>(body: &B) -> Result<Map<String, Value>, Code> {
    match serde_json::to_value(body) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(Code::HelperUnsupported),
    }
}

/// The fixed cause sentence of a refusal at this layer.
#[must_use]
pub fn cause_of(code: Code) -> &'static str {
    match code {
        Code::HelperUnsupported => "this helper does not speak that message or version",
        Code::HelperUpdateRequired => "this helper is below the minimum version: update it",
        Code::HelperFrameTooLarge => "the transfer is out of order, incomplete or past its cap",
        Code::HelperBusy => "this helper holds as much as it takes: retry later",
        _ => "refused",
    }
}
