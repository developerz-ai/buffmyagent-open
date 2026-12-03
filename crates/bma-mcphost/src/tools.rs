//! What a server says, shaped for the cloud as data. Tool descriptions and results are
//! untrusted: they are returned (flag `untrusted_content`), hashed, counted and cut, never read
//! as instructions and never acted on here.
//!
//! - `mcp.list`: every page of `tools/list` (at most [`MAX_PAGES`] pages, [`MAX_TOOLS`] tools,
//!   [`MAX_TOOLS_BYTES`] in all),
//!   each tool's name, description and input schema, and `tools_sha256`: the SHA-256 of the
//!   RFC 8785 text of `[{name, description, inputSchema}]` sorted by name, for 103's pin and
//!   its review of description changes.
//! - `mcp.call`: the text items of the result, inline up to the call's `inline_bytes`, else
//!   stored through the executor's `HandleSink` and answered as a handle.

use bma_broker::Refusal;
use bma_canon::{canonicalize_to_bytes, parse_json_text};
use bma_capability::{Cancel, Json};
use bma_exec::{HandleOwner, HandleSink};
use bma_types::Code;
use bytes::Bytes;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::time::Duration;

use crate::rpc::{Reply, Rpc};

/// The most `tools/list` pages read.
pub const MAX_PAGES: usize = 100;
/// The most tools kept.
pub const MAX_TOOLS: usize = 1000;
/// The most bytes of tools kept across every page (their JSON text): past it the list is
/// `X_HOST_RESPONSE_TOO_LARGE`, cause `tools`.
pub const MAX_TOOLS_BYTES: usize = 8 * 1024 * 1024;
const FLAGS: &[&str] = &["untrusted_content"];
const MAX_ERROR_TEXT: usize = 4096;

fn bad_answer() -> Refusal {
    Refusal::from(Code::HostUnreachable).with_cause("server_answer")
}

/// One tool, as data.
fn tool_of(value: &Value) -> Option<Value> {
    let name = value.get("name")?.as_str()?;
    Some(json!({
        "name": name,
        "description": value.get("description").cloned().unwrap_or(Value::Null),
        "inputSchema": value.get("inputSchema").cloned().unwrap_or(Value::Null),
    }))
}

/// `tools_sha256` over `tools` (each `{name, description, inputSchema}`), sorted by name.
///
/// # Errors
///
/// `X_CANONICAL_INVALID` when a schema cannot be canonicalized (a non-finite number, depth).
pub fn tools_sha256(tools: &[Value]) -> Result<String, Refusal> {
    let mut sorted = tools.to_vec();
    sorted.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    let text = serde_json::to_string(&sorted).map_err(|_| bad_answer())?;
    let fault = |f: bma_canon::Fault| Refusal::from(Code::CanonicalInvalid).with_cause(f.field());
    let parsed = parse_json_text(&text, "tools").map_err(fault)?;
    let bytes = canonicalize_to_bytes(&parsed, "tools").map_err(fault)?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

/// Every tool of the server.
///
/// # Errors
///
/// The session's faults, `X_HOST_UNREACHABLE` for an answer that is not a tool list,
/// `X_HOST_RESPONSE_TOO_LARGE` cause `tools` past [`MAX_TOOLS_BYTES`].
pub async fn list(rpc: &Rpc, timeout: Duration, cancel: &Cancel) -> Result<Json, Refusal> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut tools: Vec<Value> = Vec::new();
    let mut cursor: Option<String> = None;
    let mut bytes = 0usize;
    for _ in 0..MAX_PAGES {
        let params = match &cursor {
            Some(cursor) => json!({ "cursor": cursor }),
            None => json!({}),
        };
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let reply = rpc
            .request("tools/list", &params, left, cancel.clone())
            .await?;
        let page = reply.map_err(|_| bad_answer())?;
        let listed = page
            .get("tools")
            .and_then(Value::as_array)
            .ok_or_else(bad_answer)?;
        for tool in listed.iter().filter_map(tool_of) {
            if tools.len() >= MAX_TOOLS {
                break;
            }
            bytes = bytes.saturating_add(serde_json::to_string(&tool).map_or(0, |t| t.len()));
            if bytes > MAX_TOOLS_BYTES {
                return Err(Refusal::from(Code::HostResponseTooLarge).with_cause("tools"));
            }
            tools.push(tool);
        }
        cursor = page
            .get("nextCursor")
            .and_then(Value::as_str)
            .map(str::to_owned);
        if cursor.is_none() || tools.len() >= MAX_TOOLS {
            break;
        }
    }
    let hash = tools_sha256(&tools)?;
    let mut out = Json::new();
    out.insert("tools".into(), Value::Array(tools));
    out.insert("tools_sha256".into(), Value::from(hash));
    out.insert("flags".into(), json!(FLAGS));
    Ok(out)
}

/// Where a large result goes, and for whom.
pub struct Sink<'a> {
    /// The executor's sink.
    pub handles: &'a dyn HandleSink,
    /// The org and project that may read it back.
    pub owner: HandleOwner,
    /// Unix seconds.
    pub now: u64,
    /// The inline cap.
    pub inline_bytes: u64,
}

/// Shapes a `tools/call` reply.
///
/// # Errors
///
/// `X_HOST_RESPONSE_TOO_LARGE` from the sink when the org holds too much.
pub fn call_result(reply: Reply, sink: &Sink<'_>) -> Result<Json, Refusal> {
    let (texts, omitted, is_error) = match reply {
        Ok(result) => {
            let items = result
                .get("content")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let texts: Vec<Value> = items
                .iter()
                .filter(|item| item.get("type").and_then(Value::as_str) == Some("text"))
                .filter_map(|item| item.get("text").and_then(Value::as_str))
                .map(|text| json!({ "type": "text", "text": text }))
                .collect();
            let omitted = items.len() - texts.len();
            let is_error = result
                .get("isError")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            (texts, omitted, is_error)
        }
        Err(error) => {
            let message = error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("error");
            let cut: String = message.chars().take(MAX_ERROR_TEXT).collect();
            (vec![json!({ "type": "text", "text": cut })], 0, true)
        }
    };
    let content = Value::Array(texts);
    let bytes = serde_json::to_vec(&content).map_err(|_| bad_answer())?;
    let mut out = Json::new();
    out.insert("is_error".into(), Value::Bool(is_error));
    out.insert("omitted".into(), Value::from(omitted));
    out.insert("flags".into(), json!(FLAGS));
    if bytes.len() as u64 <= sink.inline_bytes {
        out.insert("content".into(), content);
    } else {
        let size = bytes.len();
        let stored = sink
            .handles
            .put(&sink.owner, Bytes::from(bytes), sink.now)?;
        out.insert("handle".into(), Value::from(stored.id));
        out.insert("bytes".into(), Value::from(size));
    }
    Ok(out)
}
