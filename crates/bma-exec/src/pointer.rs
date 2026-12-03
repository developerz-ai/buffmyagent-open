//! Fills of `exec.batch` (slice 19). `at` is a JSON pointer into a step's `exec` and may only
//! reach into `request`: a URL path segment or query value, a header value not on the deny list,
//! the body, or a SQL parameter's value. A pointer into `connection`, `items`, `consent`,
//! `approval`, `nonce`, `exp`, the SQL text or a URL's scheme, host or port is refused when the
//! batch is parsed. After a URL fill the URL is parsed again and its host and port must be the
//! ones before, else `X_HOST_URL_INVALID`.
//!
//! A value comes from an earlier step's inline body (or SQL result) by JSON pointer, at most
//! 64 KiB serialized. A value behind a handle is refused: read it first.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_broker::{BoundUrl, Refusal, filter_request};
use bma_types::Code;
use serde_json::Value;

use crate::batch_message::{BODY_NOT_KEPT, MAX_FILL_BYTES};
use crate::message::Kind;
use crate::result::{BodyResult, ExecResult, Status};

/// Where a fill writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// The `n`th path segment of `request.url`, from 0.
    PathSegment(usize),
    /// The value of query parameter `name` (added when absent).
    Query(String),
    /// The value of `request.headers[n]`.
    Header(usize),
    /// `request.body_b64` as JSON, at this pointer (empty: the whole body).
    Body(String),
    /// `request.params[n].v`.
    SqlParam(usize),
}

/// The cause of a fill whose source step's body a batch record did not keep.
pub(crate) const NOT_KEPT: &str = "fill source not kept";

fn refused(cause: &'static str) -> Refusal {
    Refusal::from(Code::BrokerRequestInvalid).with_cause(cause)
}

/// The reference tokens of a JSON pointer (RFC 6901).
fn tokens(pointer: &str) -> Option<Vec<String>> {
    let rest = pointer.strip_prefix('/')?;
    Some(
        rest.split('/')
            .map(|token| token.replace("~1", "/").replace("~0", "~"))
            .collect(),
    )
}

fn index(token: &str) -> Option<usize> {
    let canonical = token == "0" || !token.starts_with('0');
    canonical.then(|| token.parse().ok()).flatten()
}

/// Parses `at` for a step of `kind` whose `exec` is `exec`. Refused unless it is one of the
/// targets above.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID` with cause `fill target`.
pub fn parse_at(at: &str, kind: Kind, exec: &Value) -> Result<Target, Refusal> {
    let bad = || refused("fill target");
    let tokens = tokens(at).ok_or_else(bad)?;
    let parts: Vec<&str> = tokens.iter().map(String::as_str).collect();
    let target = match (kind, parts.as_slice()) {
        (Kind::Http | Kind::McpHttp, ["request", "url", "path", n]) => {
            Target::PathSegment(index(n).ok_or_else(bad)?)
        }
        (Kind::Http | Kind::McpHttp, ["request", "url", "query", name]) if !name.is_empty() => {
            Target::Query((*name).to_owned())
        }
        (Kind::Http | Kind::McpHttp, ["request", "headers", n, "1"]) => {
            let n = index(n).ok_or_else(bad)?;
            let name = exec
                .pointer(&format!("/request/headers/{n}/0"))
                .and_then(Value::as_str)
                .ok_or_else(bad)?;
            // A header the broker would drop or refuse is never a fill target.
            let (kept, dropped) =
                filter_request(&[(name.to_owned(), "x".to_owned())], &[]).map_err(|_| bad())?;
            if !dropped.is_empty() || kept.is_empty() {
                return Err(bad());
            }
            Target::Header(n)
        }
        (Kind::Http | Kind::McpHttp, ["request", "body", rest @ ..]) => {
            let pointer: String = rest
                .iter()
                .map(|token| format!("/{}", escape(token)))
                .collect();
            Target::Body(pointer)
        }
        (Kind::Sql, ["request", "params", n, "v"]) => Target::SqlParam(index(n).ok_or_else(bad)?),
        _ => return Err(bad()),
    };
    Ok(target)
}

fn escape(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

/// The value at `pointer` in a finished step's answer: its inline body as JSON, or its SQL
/// result.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID`: the step did not end `ok`, its body is behind a handle, it is not
/// JSON, the pointer finds nothing, or the value is over 64 KiB; `fill source not kept` when a
/// batch record dropped the body as too large.
pub fn source(result: &ExecResult, pointer: &str) -> Result<Value, Refusal> {
    if result.status != Status::Ok {
        return Err(refused("fill source failed"));
    }
    let document = match (&result.body, &result.sql) {
        (Some(BodyResult::Inline { inline_b64 }), _) => {
            let bytes = URL_SAFE_NO_PAD
                .decode(inline_b64.as_bytes())
                .map_err(|_| refused("fill source"))?;
            serde_json::from_slice(&bytes).map_err(|_| refused("fill source not json"))?
        }
        (Some(BodyResult::Handle { .. }), _) => return Err(refused("fill from handle")),
        (None, Some(sql)) if sql.handle.is_none() => {
            serde_json::to_value(sql).map_err(|_| refused("fill source"))?
        }
        (None, Some(_)) => return Err(refused("fill from handle")),
        (None, None) if result.meta.reason.as_deref() == Some(BODY_NOT_KEPT) => {
            return Err(refused(NOT_KEPT));
        }
        (None, None) => return Err(refused("fill source empty")),
    };
    let value = document
        .pointer(pointer)
        .cloned()
        .ok_or_else(|| refused("fill pointer"))?;
    let size = serde_json::to_vec(&value).map_or(usize::MAX, |bytes| bytes.len());
    if size > MAX_FILL_BYTES {
        return Err(refused("fill too large"));
    }
    Ok(value)
}

/// The text a value takes in a URL, a header or a SQL parameter.
fn text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// Writes `value` at `target` in `exec`.
///
/// # Errors
///
/// `X_HOST_URL_INVALID` when a URL fill would change the host or port or does not parse;
/// `X_BROKER_REQUEST_INVALID` when the target is not there.
pub fn apply(exec: &mut Value, target: &Target, value: &Value) -> Result<(), Refusal> {
    let missing = || refused("fill target");
    match target {
        Target::PathSegment(_) | Target::Query(_) => {
            let slot = exec.pointer_mut("/request/url").ok_or_else(missing)?;
            let before = BoundUrl::parse(slot.as_str().ok_or_else(missing)?)?;
            let after = crate::pointer_url::filled(&before, target, &text(value))?;
            *slot = Value::String(after);
        }
        Target::Header(n) => {
            let slot = exec
                .pointer_mut(&format!("/request/headers/{n}/1"))
                .ok_or_else(missing)?;
            *slot = Value::String(text(value));
        }
        Target::Body(pointer) => {
            let slot = exec.pointer_mut("/request/body_b64").ok_or_else(missing)?;
            let body = if pointer.is_empty() {
                serde_json::to_vec(value).map_err(|_| missing())?
            } else {
                let bytes = slot
                    .as_str()
                    .and_then(|b64| URL_SAFE_NO_PAD.decode(b64.as_bytes()).ok())
                    .ok_or_else(missing)?;
                let mut document: Value =
                    serde_json::from_slice(&bytes).map_err(|_| refused("fill body not json"))?;
                *document.pointer_mut(pointer).ok_or_else(missing)? = value.clone();
                serde_json::to_vec(&document).map_err(|_| missing())?
            };
            *slot = Value::String(URL_SAFE_NO_PAD.encode(body));
        }
        Target::SqlParam(n) => {
            let slot = exec
                .pointer_mut(&format!("/request/params/{n}/v"))
                .ok_or_else(missing)?;
            *slot = match value {
                Value::Null => Value::Null,
                other => Value::String(text(other)),
            };
        }
    }
    Ok(())
}
