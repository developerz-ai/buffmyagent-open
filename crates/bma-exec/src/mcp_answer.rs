//! Step 9 of the `mcp_http` kind: the upstream's answer as a result. An event stream is read to
//! its end or the call's deadline, and the upstream's session id is removed.

use std::time::Instant;

use bma_broker::{Fetched, Refusal};
use bma_types::Code;
use bytes::BytesMut;

use crate::executor::{Executor, elapsed_ms};
use crate::http::Prepared;
use crate::mcp_http::SESSION_HEADER;
use crate::message::ExecRequest;
use crate::output;
use crate::result::{ExecFlag, ExecResult, ExecWarning, HttpResult};

/// `result` with `proxy_fallback_used` when a refresh of the call went direct.
pub(crate) fn flagged(mut result: ExecResult, fallback: bool) -> ExecResult {
    if fallback && !result.flags.contains(&ExecFlag::ProxyFallbackUsed) {
        result.flags.push(ExecFlag::ProxyFallbackUsed);
    }
    result
}

/// Step 9 for an MCP answer: a stream ends at the deadline, the session id is removed.
pub(crate) async fn finish(
    exec: &Executor,
    request: &ExecRequest,
    prepared: &Prepared,
    mut fetched: Fetched,
    dropped: Vec<ExecWarning>,
    started: Instant,
) -> ExecResult {
    let hash = Some(prepared.request_hash.clone());
    let content_type = fetched
        .headers
        .iter()
        .find(|(name, _)| name == "content-type")
        .map(|(_, value)| value.clone());
    let stream = content_type
        .as_deref()
        .is_some_and(|value| value.trim_start().starts_with("text/event-stream"));
    let mut collected = BytesMut::new();
    while let Some(chunk) = fetched.body.next_chunk().await {
        match chunk {
            Ok(bytes) => collected.extend_from_slice(&bytes),
            // An event stream is read until the deadline: what arrived is the answer.
            Err(Code::HostTimeout) if stream => break,
            Err(code) => return output::refused(request, &Refusal::from(code), hash),
        }
    }
    let (body, stored) = match output::body_result(exec, request, collected.freeze(), content_type)
    {
        Ok(done) => done,
        Err(refusal) => return output::refused(request, &refusal, hash),
    };
    let mut headers = std::mem::take(&mut fetched.headers);
    headers.retain(|(name, _)| !name.eq_ignore_ascii_case(SESSION_HEADER));
    let mut result = ExecResult::ok(&request.id);
    result.flags = fetched.flags().into_iter().map(Into::into).collect();
    result.redactions = fetched.redactions();
    result.warnings = dropped;
    result
        .warnings
        .extend(fetched.warnings.drain(..).map(Into::into));
    result.warnings.extend(stored);
    result.http = Some(HttpResult {
        status: fetched.status,
        headers,
        final_url: std::mem::take(&mut fetched.final_url),
    });
    result.body = Some(body);
    result.request_hash = hash;
    result.timing_ms.resolve = prepared.resolve_ms;
    result.timing_ms.dial = elapsed_ms(started);
    result
}
