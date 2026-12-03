//! The two calls the daemon makes on its `exec` path, so the daemon's side stays two lines:
//! [`admit_request`] before the executor runs, [`record_result`] after. Both read the files of
//! one enrolment's directory fresh on every call: a change at the machine counts at once.

use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_broker::{BoundUrl, Refusal};
use bma_exec::message::{HttpRequest, Kind};
use bma_exec::{BodyResult, ExecRequest, ExecResult, Status};
use bma_types::ConnectionId;

use crate::activity;
use crate::admit::{Call, admit};
use crate::grants::Grants;
use crate::owner::Owner;
use crate::store::WriteError;

/// The facts of `request` that [`admit`] reads.
#[must_use]
pub fn call_of(request: &ExecRequest) -> Call<'_> {
    let connection = &request.connection;
    Call {
        person: request.actor.person.as_deref(),
        connection: connection.id,
        open: connection.open || (connection.hosts.is_empty() && connection.secret.is_none()),
        has_secret: connection.secret.is_some(),
    }
}

/// Admits `request` on the enrolment in `enrolment_dir` (its owner and team switch).
///
/// # Errors
///
/// [`admit`]'s refusals.
pub fn admit_request(enrolment_dir: &Path, request: &ExecRequest) -> Result<(), Refusal> {
    let owner = Owner::load(enrolment_dir);
    let grants = Grants::load(enrolment_dir);
    admit(&owner, &grants, &call_of(request))
}

/// The host a call reached: the URL's host for `http` and `mcp_http`, the row's one host for
/// `sql`. `None` when it cannot be read (nothing is recorded then).
#[must_use]
pub fn host_of(request: &ExecRequest) -> Option<String> {
    match request.connection.kind {
        Kind::Http | Kind::McpHttp => {
            let http: HttpRequest = serde_json::from_value(request.request.clone()).ok()?;
            Some(BoundUrl::parse(&http.url).ok()?.host().to_string())
        }
        _ => request.connection.hosts.first().cloned(),
    }
}

fn body_bytes(body: &BodyResult) -> u64 {
    match body {
        BodyResult::Inline { inline_b64 } => URL_SAFE_NO_PAD
            .decode(inline_b64.as_bytes())
            .map_or(0, |bytes| bytes.len() as u64),
        BodyResult::Handle { bytes, .. } => *bytes,
    }
}

/// The bytes a result carried back: the body, or the SQL rows (inline as JSON, or the handle).
#[must_use]
pub fn bytes_of(result: &ExecResult) -> u64 {
    let body = result.body.as_ref().map_or(0, body_bytes);
    let sql = result.sql.as_ref().map_or(0, |sql| {
        let inline = serde_json::to_vec(&sql.rows_inline).map_or(0, |rows| rows.len() as u64);
        inline.saturating_add(sql.handle.as_ref().map_or(0, body_bytes))
    });
    body.saturating_add(sql)
}

/// Counts a call that ran (`status: ok`) in the enrolment's activity: `connection` and `host`
/// are read with [`host_of`] before the request is handed to the executor. Refused and failed
/// calls are not counted: they moved nothing.
///
/// # Errors
///
/// The activity file could not be written.
pub fn record_result(
    enrolment_dir: &Path,
    now: u64,
    connection: ConnectionId,
    host: Option<&str>,
    result: &ExecResult,
) -> Result<(), WriteError> {
    match host {
        Some(host) if result.status == Status::Ok => {
            activity::record(enrolment_dir, now, connection, host, bytes_of(result))
        }
        _ => Ok(()),
    }
}
