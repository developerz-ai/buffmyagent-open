//! One node `request`, end to end, on one enrolment.
//!
//! | Step | Refusal |
//! |---|---|
//! | `bma_proto::decode` under the version floor `hello.result` or the signed manifest set | `X_HELPER_UNSUPPORTED`, `X_HELPER_UPDATE_REQUIRED`; a frame of another protocol is counted |
//! | `kill` goes first: never queued, never busy, never cancelled by what it cancels (`105/14`) | - |
//! | Paused: only `ping`, `kill`, `resume`, `update.check` and `handle.*` pass | `X_HELPER_PAUSED` |
//! | At most 64 in flight on this enrolment, none while a kill holds the door; paused again after admission | `X_HELPER_BUSY`, `X_HELPER_PAUSED` |
//! | A cancel (tunnel, kill, shutdown) drops an `exec` at once: its dial and connection close, a SQL statement is cancelled on the server as its future drops | `X_HELPER_OFFLINE` cause `outcome_unknown` |
//! | `oauth.*` runs to completion within its own deadline. A capability is told through its `Cancel` and gets [`CANCEL_GRACE`] to answer; one that has not answered by then is dropped, so a kill is never held by a capability that ignores its `Cancel` | `X_HELPER_PAUSED` when paused, else `X_HELPER_TIMEOUT` cause `stopped` |
//! | The daemon's own types, else the capability that registered `t` | `X_HELPER_UNSUPPORTED` for nobody's |
//! | The reply fits one frame | `X_HELPER_FRAME_TOO_LARGE` |
//!
//! A refusal's `meta` rides in the reply body as `{ "meta": { … } }`. A tunnel cancel, a kill or a
//! shutdown fires the request's [`Cancel`]. No body is ever logged. Each request runs in a span
//! naming its enrolment (`org`), so its log lines land in that enrolment's file (`bma-control`).

use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::time::Duration;

use bma_broker::Refusal;
use bma_capability::{Cancel, Ctx, Host, Json, Shutdown};
use bma_proto::messages::{ChunkBody, PingResult};
use bma_proto::size::INLINE_MAX_BYTES;
use bma_proto::{DecodeOutcome, Reply, decode};
use bma_types::Code;
use serde::Serialize;
use serde_json::Value;
use tracing::Instrument;

use crate::enrolment::EnrolmentCtx;
use crate::flight::Full;
use crate::{changes, exec, hello};

/// How long cancelled work may take to answer before it is dropped.
pub const CANCEL_GRACE: Duration = Duration::from_millis(500);

/// Types answered while the enrolment is paused (`105/14`). `secret.evict` and `exec.cancel` only
/// ever stop work, so a paused helper still serves them (review round 3, R3-4).
#[must_use]
pub fn answers_while_paused(t: &str) -> bool {
    matches!(
        t,
        "ping" | "kill" | "resume" | "update.check" | "secret.evict" | "exec.cancel"
    ) || t.starts_with("handle.")
}

fn json_of<B: Serialize>(body: &B) -> Result<Json, Refusal> {
    match serde_json::to_value(body) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(Refusal::from(Code::HelperUnsupported)),
    }
}

/// The reply to a refused request of type `t`, with the refusal's `meta` in its body.
#[must_use]
pub fn refused(t: &str, refusal: &Refusal) -> Value {
    let mut reply = Reply::refused(t, refusal.code);
    if !refusal.meta.is_empty() {
        let meta: Json = refusal
            .meta
            .iter()
            .map(|(name, value)| ((*name).to_owned(), Value::String(value.clone())))
            .collect();
        reply.body.insert("meta".to_owned(), Value::Object(meta));
    }
    serde_json::to_value(reply).unwrap_or(Value::Null)
}

fn reply(t: &str, answer: Result<Json, Refusal>) -> Value {
    let built = match answer {
        Ok(body) => Reply::ok(t, &body)
            .ok()
            .and_then(|r| serde_json::to_value(r).ok()),
        Err(refusal) => Some(refused(t, &refusal)),
    };
    match built {
        Some(value) if serde_json::to_string(&value).is_ok_and(|s| s.len() <= INLINE_MAX_BYTES) => {
            value
        }
        _ => refused(t, &Refusal::from(Code::HelperFrameTooLarge)),
    }
}

/// Answers one node `request` frame. `request_cancel` fires when the tunnel drops the request.
pub async fn handle(ctx: &Arc<EnrolmentCtx>, frame: Value, mut request_cancel: Cancel) -> Value {
    let mut policy = ctx.policy.lock().map(|policy| *policy).unwrap_or_default();
    policy.update_required |= bma_update::configured().is_some_and(|updater| updater.too_old());
    let envelope = match decode(&frame, &policy) {
        DecodeOutcome::Accept(envelope) => envelope,
        DecodeOutcome::Refuse(reply) => return serde_json::to_value(reply).unwrap_or(Value::Null),
        DecodeOutcome::Drop(reason) => {
            ctx.drops.record(reason);
            return refused("unknown", &Refusal::from(Code::HelperUnsupported));
        }
    };
    let t = envelope.t;
    let span = tracing::info_span!("request", org = %ctx.slug, t = %t);
    if t == "kill" {
        let answer = capability(ctx, &t, envelope.body, Cancel::never());
        return reply(&t, answer.instrument(span).await);
    }
    let refused_paused = || ctx.paused().is_some() && !answers_while_paused(&t);
    if refused_paused() {
        return reply(&t, Err(Refusal::from(Code::HelperPaused)));
    }
    // Stopping is checked under the in-flight lock, so nothing is admitted after a shutdown
    // began its drain.
    let mut slot = match ctx
        .flight
        .admit_work(crate::flight::Work::of(&envelope.body))
    {
        Ok(slot) => slot,
        Err(Full::Stopping) => return reply(&t, Err(Refusal::from(Code::HelperOffline))),
        Err(Full::Busy) => return reply(&t, Err(Refusal::from(Code::HelperBusy))),
    };
    // A pause stored between the check above and the admission is a pause all the same.
    if refused_paused() {
        return reply(&t, Err(Refusal::from(Code::HelperPaused)));
    }
    let (source, cancel) = Cancel::pair();
    // The work is dropped at the end of this block, before its slot frees: a kill that waits
    // for the slots to empty waits for the work itself to be gone.
    let started = std::time::Instant::now();
    let mut cancelled = false;
    let answer = {
        let mut work = pin!(route(ctx, &t, envelope.body, cancel).instrument(span));
        tokio::select! {
            answer = &mut work => Some(answer),
            () = request_cancel.cancelled() => {
                cancelled = true;
                after_cancel(ctx, &t, &source, work).await
            }
            () = slot.cancel.cancelled() => {
                cancelled = true;
                after_cancel(ctx, &t, &source, work).await
            }
        }
    };
    if cancelled {
        let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        tracing::debug!(target: "bma.stop", t = %t, ms, "request: work dropped");
    }
    drop(slot);
    match answer {
        Some(answer) => reply(&t, answer),
        None => outcome_unknown(&t),
    }
}

/// The answer to an `exec` (or a late `mcp.call`) dropped on a cancel: `X_HELPER_OFFLINE`, cause `outcome_unknown`. The
/// executor does not say whether the call had reached its send step, so the caller is never told
/// it did not happen.
fn outcome_unknown(t: &str) -> Value {
    let mut reply = Reply::refused(t, Code::HelperOffline);
    reply.cause = Some(OUTCOME_UNKNOWN.to_owned());
    serde_json::to_value(reply).unwrap_or(Value::Null)
}

/// The cause of a dropped `exec`.
pub const OUTCOME_UNKNOWN: &str = "outcome_unknown";

/// The daemon's own calls whose future is dropped on a tunnel cancel, a kill or a shutdown (its
/// dial and its upstream connection with it): `exec` only. `oauth.*` runs to completion within
/// its own deadline, so a rotated refresh token is never lost mid-flight. A capability is told
/// through its `Cancel` and has [`CANCEL_GRACE`] to answer; after that its work is dropped, so a
/// kill is never held by a capability that ignores its `Cancel`.
#[must_use]
pub fn drops_on_cancel(t: &str) -> bool {
    t == "exec"
}

/// Work of `t` that may have acted by the time a cancel's grace runs out: a stdio server's
/// `mcp.call` (its line may be written). Dropped, it answers `outcome_unknown`, as `exec`.
#[must_use]
pub fn may_have_acted(t: &str) -> bool {
    t == "mcp.call"
}

/// What a cancel does to the work of `t`: fires its own cancel, then drops an `exec` at once
/// (`None`: the outcome is unknown), lets `oauth.*` finish, and gives anything else
/// [`CANCEL_GRACE`] to answer before it is dropped (an `mcp.call` dropped then is unknown too).
async fn after_cancel(
    ctx: &EnrolmentCtx,
    t: &str,
    source: &bma_capability::CancelSource,
    work: Pin<&mut impl Future<Output = Result<Json, Refusal>>>,
) -> Option<Result<Json, Refusal>> {
    source.cancel();
    tracing::debug!(target: "bma.stop", t, "request: cancelled");
    if drops_on_cancel(t) {
        return None;
    }
    if t.starts_with("oauth.") {
        return Some(work.await);
    }
    Some(match tokio::time::timeout(CANCEL_GRACE, work).await {
        Ok(answer) => answer,
        // A call may have reached its server: dropped, its outcome is unknown, never "not run".
        Err(_) if may_have_acted(t) => return None,
        Err(_) if ctx.paused().is_some() => Err(Refusal::from(Code::HelperPaused)),
        Err(_) => Err(Refusal::from(Code::HelperTimeout).with_cause("stopped")),
    })
}

async fn route(
    ctx: &Arc<EnrolmentCtx>,
    t: &str,
    body: Json,
    cancel: Cancel,
) -> Result<Json, Refusal> {
    match t {
        "ping" => json_of(&PingResult {
            now: hello::now_ms(),
        }),
        "exec" => {
            let bytes = exec::exec_bytes(body, &ctx.transfers)?;
            let result = exec::exec(&ctx.executors, &ctx.dirs.enrolment, ctx.org, bytes).await?;
            json_of(&result)
        }
        "chunk" => {
            let chunk: ChunkBody = serde_json::from_value(Value::Object(body))
                .map_err(|_| Refusal::from(Code::HelperUnsupported))?;
            json_of(&ctx.transfers.accept(&chunk)?)
        }
        "secret.evict" => {
            let items = exec::evict(&ctx.executors, body)?;
            let _ = ctx.stop(&Shutdown::Evict(items)).await;
            Ok(Json::new())
        }
        "exec.cancel" => crate::exec_stop::cancel(&ctx.executors, ctx.org, body),
        "oauth.exchange" | "oauth.refresh" | "oauth.forget" => {
            exec::oauth(&ctx.executors, ctx.org, t, body).await
        }
        "gate.change" => changes::gate_change(ctx, body),
        "approver.add" | "approver.revoke" | "resume" => changes::approver(ctx, t, body),
        // 104/19 and 104/21 own these bodies; not built.
        "exec.batch" => Err(bma_broker::Capability::Batches.refusal()),
        "watch.set" | "watch.remove" => Err(bma_broker::Capability::Watches.refusal()),
        _ => capability(ctx, t, body, cancel).await,
    }
}

/// The registered `kill` capability on this enrolment, as the socket's `stop-all` asks it.
///
/// # Errors
///
/// The capability's refusal; `X_HELPER_UNSUPPORTED` when none registered `kill`.
pub async fn kill(ctx: &Arc<EnrolmentCtx>, body: Json) -> Result<Json, Refusal> {
    let span = tracing::info_span!("request", org = %ctx.slug, t = "kill");
    capability(ctx, "kill", body, Cancel::never())
        .instrument(span)
        .await
}

async fn capability(
    ctx: &Arc<EnrolmentCtx>,
    t: &str,
    body: Json,
    cancel: Cancel,
) -> Result<Json, Refusal> {
    let scope = ctx
        .scope()
        .ok_or_else(|| Refusal::from(Code::HelperOffline))?;
    let built = ctx
        .capabilities()
        .iter()
        .find(|built| built.registration.types.contains(&t))
        .ok_or_else(|| Refusal::from(Code::HelperUnsupported))?;
    let request = Ctx { scope, cancel };
    built.capability.handle(&request, t, body).await
}
