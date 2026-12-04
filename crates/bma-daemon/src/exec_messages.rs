//! The messages the executor answers on a helper: `exec`, `secret.evict`,
//! `oauth.exchange|refresh|forget`, re-exported from [`crate::exec`].

use std::path::Path;

use bma_broker::Refusal;
use bma_capability::Json;
use bma_egress::LocalMarks;
use bma_exec::ExecResult;
use bma_proto::messages::{ExecXfer, SecretEvict};
use bma_resolve::Clock;
use bma_types::{Code, OrgId};
use serde_json::Value;

use crate::exec::{Executors, SystemClock};
use crate::transfer::Transfers;

fn refusal(code: Code) -> Refusal {
    Refusal::from(code)
}

/// The bytes of an `exec` body: the transfer it names, or the body itself.
///
/// # Errors
///
/// The transfer is unknown, idle or incomplete.
pub fn exec_bytes(body: Json, transfers: &Transfers) -> Result<Vec<u8>, Refusal> {
    if body.contains_key("xfer") {
        let xfer: ExecXfer = serde_json::from_value(Value::Object(body))
            .map_err(|_| refusal(Code::BrokerRequestInvalid))?;
        return transfers.take(&xfer.xfer).map_err(refusal);
    }
    serde_json::to_vec(&Value::Object(body)).map_err(|_| refusal(Code::BrokerRequestInvalid))
}

/// Runs one `exec` for enrolment `org`, on the executor its connection's mark picks.
///
/// # Errors
///
/// The owner and team-switch refusal (`105/18`), before anything is resolved: it carries
/// `meta.reason`, which an [`ExecResult`] has no field for, so it is answered as a refused reply
/// (`{ "meta": { "reason": … } }` in its body). Every other refusal is an [`ExecResult`].
pub async fn exec(
    executors: &Executors,
    marks_dir: &Path,
    org: OrgId,
    bytes: Vec<u8>,
) -> Result<ExecResult, Refusal> {
    let request = match bma_exec::parse(&bytes) {
        Ok(request) => request,
        Err((id, refusal)) => return Ok(ExecResult::refusal(&id, &refusal)),
    };
    drop(bytes);
    // A request for another org is refused before any secret is opened: nothing of one org is
    // reachable from another's tunnel.
    if request.org != org {
        let refused = Refusal::from(Code::BrokerRequestInvalid).with_cause("org");
        return Ok(ExecResult::refusal(&request.id, &refused));
    }
    // Before anything is written: an `exp` past the ceiling (the admission hook checks it again
    // for calls that capabilities run).
    if let Err(refused) = crate::admit::exp_within_ceiling(request.exp, SystemClock.now()) {
        return Ok(ExecResult::refusal(&request.id, &refused));
    }
    // Whose call this is (`105/18`): the owner's, or a teammate's on a connection the owner
    // turned on here. Decided before anything is resolved or dialed.
    bma_egress::hook::admit_request(marks_dir, &request)?;
    let (connection, host) = (request.connection.id, bma_egress::hook::host_of(&request));
    let marks = LocalMarks::load(marks_dir);
    let executor = executors.for_request(&marks, &request);
    let result = executor.run(request).await;
    record(marks_dir, connection, host, &result).await;
    Ok(result)
}

/// Counts a call in the enrolment's activity on the blocking pool: the file is read, written and
/// synced, which never runs on a runtime worker.
async fn record(
    marks_dir: &Path,
    connection: bma_types::ConnectionId,
    host: Option<String>,
    result: &ExecResult,
) {
    let Some(host) = host.filter(|_| result.status == bma_exec::Status::Ok) else {
        return;
    };
    let (dir, bytes) = (marks_dir.to_path_buf(), bma_egress::hook::bytes_of(result));
    let written = tokio::task::spawn_blocking(move || {
        bma_egress::activity::record(&dir, SystemClock.now(), connection, &host, bytes)
    })
    .await;
    if !matches!(written, Ok(Ok(()))) {
        tracing::warn!("activity.json could not be written");
    }
}

/// `secret.evict`: forget the items' values now.
///
/// # Errors
///
/// A body that is not `{ item_ids }`.
pub fn evict(executors: &Executors, body: Json) -> Result<Vec<bma_types::ItemId>, Refusal> {
    let evict: SecretEvict = serde_json::from_value(Value::Object(body))
        .map_err(|_| refusal(Code::BrokerRequestInvalid))?;
    executors.evict(&evict.item_ids);
    Ok(evict.item_ids)
}

/// `oauth.exchange`, `oauth.refresh`, `oauth.forget` of enrolment `org`, on the executor that
/// dials public addresses (an OAuth endpoint is never a local connection). A body naming another
/// org is refused before anything is resolved, as `exec` is.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID` (cause `org`) for another or no org; the executor's refusal.
pub async fn oauth(
    executors: &Executors,
    org: OrgId,
    t: &str,
    body: Json,
) -> Result<Json, Refusal> {
    let named = body
        .get("org")
        .and_then(Value::as_str)
        .and_then(|text| text.parse::<OrgId>().ok());
    if named != Some(org) {
        return Err(Refusal::from(Code::BrokerRequestInvalid)
            .with_cause("org")
            .with_meta("field", "org"));
    }
    let bytes = serde_json::to_vec(&Value::Object(body))
        .map_err(|_| refusal(Code::BrokerRequestInvalid))?;
    let exec = executors.plain();
    let answer = match t {
        "oauth.exchange" => bma_exec::oauth::exchange(exec, &bytes).await?,
        "oauth.refresh" => bma_exec::oauth::refresh(exec, &bytes).await?,
        "oauth.forget" => bma_exec::oauth::forget(exec, &bytes).await?,
        _ => return Err(refusal(Code::HelperUnsupported)),
    };
    match answer {
        Value::Object(map) => Ok(map),
        _ => Err(refusal(Code::HelperUnsupported)),
    }
}
