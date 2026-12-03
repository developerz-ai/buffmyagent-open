//! One node `request`, end to end, on one enrolment.
//!
//! | Step | Refusal |
//! |---|---|
//! | `bma_proto::decode` under the version floor `hello.result` set | `X_HELPER_UNSUPPORTED`, `X_HELPER_UPDATE_REQUIRED`; a frame of another protocol is counted |
//! | Paused: only `ping`, `kill`, `resume`, `update.check` and `handle.*` pass | `X_HELPER_PAUSED` |
//! | At most 64 in flight on this enrolment | `X_HELPER_BUSY` |
//! | The daemon's own types, else the capability that registered `t` | `X_HELPER_UNSUPPORTED` for nobody's |
//! | The reply fits one frame | `X_HELPER_FRAME_TOO_LARGE` |
//!
//! A refusal's `meta` rides in the reply body as `{ "meta": { … } }`. A tunnel cancel, a kill or a
//! shutdown fires the request's [`Cancel`]. No body is ever logged.

use std::sync::Arc;

use bma_broker::Refusal;
use bma_capability::{Cancel, Ctx, Host, Json, Shutdown};
use bma_proto::messages::{ChunkBody, PingResult};
use bma_proto::size::INLINE_MAX_BYTES;
use bma_proto::{DecodeOutcome, Reply, decode};
use bma_types::Code;
use serde::Serialize;
use serde_json::Value;

use crate::enrolment::EnrolmentCtx;
use crate::flight::Full;
use crate::{changes, exec, hello};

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
    let policy = ctx.policy.lock().map(|policy| *policy).unwrap_or_default();
    let envelope = match decode(&frame, &policy) {
        DecodeOutcome::Accept(envelope) => envelope,
        DecodeOutcome::Refuse(reply) => return serde_json::to_value(reply).unwrap_or(Value::Null),
        DecodeOutcome::Drop(reason) => {
            ctx.drops.record(reason);
            return refused("unknown", &Refusal::from(Code::HelperUnsupported));
        }
    };
    let t = envelope.t;
    if ctx.paused().is_some() && !answers_while_paused(&t) {
        return reply(&t, Err(Refusal::from(Code::HelperPaused)));
    }
    // Stopping is checked under the in-flight lock, so nothing is admitted after a shutdown
    // began its drain.
    let mut slot = match ctx.flight.admit() {
        Ok(slot) => slot,
        Err(Full::Stopping) => return reply(&t, Err(Refusal::from(Code::HelperOffline))),
        Err(Full::Busy) => return reply(&t, Err(Refusal::from(Code::HelperBusy))),
    };
    let (source, cancel) = Cancel::pair();
    let mut work = Box::pin(route(ctx, &t, envelope.body, cancel));
    let mut fired = false;
    let dropped_on_cancel = drops_on_cancel(&t);
    let answer = loop {
        tokio::select! {
            answer = &mut work => break answer,
            () = request_cancel.cancelled(), if !fired => { fired = true; source.cancel(); }
            () = slot.cancel.cancelled(), if !fired => { fired = true; source.cancel(); }
        }
        if fired && dropped_on_cancel {
            // Dropping the work drops the broker's connection: an upstream sees it close.
            drop(work);
            drop(slot);
            return outcome_unknown(&t);
        }
    };
    drop(work);
    drop(slot);
    reply(&t, answer)
}

/// The answer to an `exec` dropped on a cancel: `X_HELPER_OFFLINE`, cause `outcome_unknown`. The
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
/// through its `Cancel` instead and answers itself.
#[must_use]
pub fn drops_on_cancel(t: &str) -> bool {
    t == "exec"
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
            let result = exec::exec(&ctx.executors, &ctx.dirs.enrolment, ctx.org, bytes).await;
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
        "exec.batch" | "watch.set" | "watch.remove" => Err(Refusal::from(Code::HelperUnsupported)),
        _ => capability(ctx, t, body, cancel).await,
    }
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
