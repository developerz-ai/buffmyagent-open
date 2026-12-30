//! Step 9: the response as an [`ExecResult`]. A body at most `inline_bytes` is answered inline;
//! a larger one goes to the [`HandleSink`](crate::HandleSink) and the result keeps a 2 KiB
//! preview, scrubbed like the body.

use std::time::Instant;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_broker::sent::Trace;
use bma_broker::{Fetched, Limits, Refusal};
use bytes::{Bytes, BytesMut};

use crate::executor::{Executor, elapsed_ms};
use crate::handle::{HandleOwner, HandleSession};
use crate::http::Prepared;
use crate::message::ExecRequest;
use crate::result::{BodyResult, ExecResult, ExecWarning, HttpResult};

/// The preview a handle result keeps.
pub const PREVIEW_BYTES: usize = 2 * 1024;

/// A refusal after step 6 carries the hash of the request it refused.
#[must_use]
pub fn refused(request: &ExecRequest, refusal: &Refusal, hash: Option<String>) -> ExecResult {
    let mut result = ExecResult::refusal(&request.id, refusal);
    result.request_hash = hash;
    result
}

/// Says on a refused `result` of an admitted call what the call did by then, as `trace` has it:
/// whether it wrote anything upstream, and the status its last request was answered with, alone.
pub(crate) fn tell_sent(result: &mut ExecResult, trace: Trace) {
    if result.code.is_none() {
        return;
    }
    result.meta.sent = Some(trace.wrote);
    result.http = trace.status.map(HttpResult::status_alone);
}

/// The owner of the handles a request makes: its org, project, and run or client session.
#[must_use]
pub fn owner(request: &ExecRequest) -> HandleOwner {
    HandleOwner {
        org: request.org,
        project: request.project.id.clone(),
        session: HandleSession::of(&request.actor),
    }
}

/// `body` inline, or stored with a preview. The warning says when storing it dropped another.
///
/// # Errors
///
/// The sink's refusal.
pub fn body_result(
    exec: &Executor,
    request: &ExecRequest,
    body: Bytes,
    content_type: Option<String>,
) -> Result<(BodyResult, Option<ExecWarning>), Refusal> {
    let inline = Limits::from(request.limits).inline_bytes;
    if body.len() as u64 <= inline {
        let inline_b64 = URL_SAFE_NO_PAD.encode(&body);
        return Ok((BodyResult::Inline { inline_b64 }, None));
    }
    let preview_b64 = URL_SAFE_NO_PAD.encode(&body[..PREVIEW_BYTES.min(body.len())]);
    let bytes = body.len() as u64;
    let stored = exec.parts.handles.put(&owner(request), body, exec.now())?;
    let warning = stored.evicted.then_some(ExecWarning::HandleEvicted);
    Ok((
        BodyResult::Handle {
            handle: stored.id,
            replica: exec.parts.replica.clone(),
            bytes,
            content_type,
            preview_b64,
        },
        warning,
    ))
}

/// Reads the body to its end (bounded by the call's cap and deadline) and builds the result.
pub async fn finish(
    exec: &Executor,
    request: &ExecRequest,
    prepared: &Prepared,
    mut fetched: Fetched,
    started: Instant,
) -> ExecResult {
    let mut collected = BytesMut::new();
    while let Some(chunk) = fetched.body.next_chunk().await {
        match chunk {
            Ok(bytes) => collected.extend_from_slice(&bytes),
            Err(code) => {
                return refused(
                    request,
                    &Refusal::from(code),
                    Some(prepared.request_hash.clone()),
                );
            }
        }
    }
    let content_type = fetched
        .headers
        .iter()
        .find(|(name, _)| name == "content-type")
        .map(|(_, value)| value.clone());
    let (body, stored_warning) = match body_result(exec, request, collected.freeze(), content_type)
    {
        Ok(done) => done,
        Err(refusal) => {
            return refused(request, &refusal, Some(prepared.request_hash.clone()));
        }
    };
    let mut result = ExecResult::ok(&request.id);
    result.flags = fetched.flags().into_iter().map(Into::into).collect();
    result.redactions = fetched.redactions();
    result.warnings = fetched.warnings.drain(..).map(Into::into).collect();
    result.warnings.extend(stored_warning);
    result.http = Some(HttpResult {
        status: fetched.status,
        headers: std::mem::take(&mut fetched.headers),
        final_url: std::mem::take(&mut fetched.final_url),
    });
    result.body = Some(body);
    result.request_hash = Some(prepared.request_hash.clone());
    result.timing_ms.resolve = prepared.resolve_ms;
    result.timing_ms.dial = elapsed_ms(started);
    result
}
