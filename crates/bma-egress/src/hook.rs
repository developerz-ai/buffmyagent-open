//! The calls the daemon makes on its `exec` path: [`admit_request`] before the executor runs,
//! [`local_dial`] to pick the executor, and after a call that ran (`status: ok`), [`host_of`] and
//! [`bytes_of`] for `crate::activity::record`, on the blocking pool. Each reads the files of one
//! enrolment's directory fresh on every call: a change at the machine counts at once.

use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_broker::{BoundUrl, Refusal};
use bma_exec::message::Kind;
use bma_exec::{BodyResult, ExecRequest, ExecResult};

use crate::admit::{Call, admit};
use crate::grants::Grants;
use crate::marks::LocalMarks;
use crate::owner::Owner;

/// The facts of `request` that [`admit`] reads.
#[must_use]
pub fn call_of(request: &ExecRequest) -> Call<'_> {
    let connection = &request.connection;
    Call {
        person: request.actor.person.as_deref(),
        connection: connection.id,
        open: connection.open || (connection.hosts.is_empty() && connection.secret.is_none()),
        // With no row hosts the resolver compares nothing with the sealed binding, so the frame
        // could pick any item of the org: that is no binding for anyone but the owner.
        has_secret: connection.secret.is_some() && !connection.hosts.is_empty(),
    }
}

/// Admits `request` on the enrolment in `enrolment_dir` (its owner and team switch).
///
/// # Errors
///
/// [`admit`]'s refusals.
pub fn admit_request(enrolment_dir: &Path, request: &ExecRequest) -> Result<(), Refusal> {
    admit_in(enrolment_dir, &call_of(request))
}

/// Admits `call` on the enrolment in `enrolment_dir`: what [`admit_request`] does, for a message
/// that is not an `exec` (a stdio MCP server's `mcp.list` and `mcp.call`).
///
/// # Errors
///
/// [`admit`]'s refusals.
pub fn admit_in(enrolment_dir: &Path, call: &Call<'_>) -> Result<(), Refusal> {
    let owner = Owner::load(enrolment_dir);
    let grants = Grants::load(enrolment_dir);
    admit(&owner, &grants, call)
}

/// Admits owner-only work on the enrolment in `enrolment_dir` ([`crate::admit::admit_owner`]).
///
/// # Errors
///
/// [`crate::admit::admit_owner`]'s refusals.
pub fn admit_owner(enrolment_dir: &Path, person: Option<&str>) -> Result<(), Refusal> {
    crate::admit::admit_owner(&Owner::load(enrolment_dir), person)
}

/// True when `request` may run on the executor that dials loopback and private addresses:
/// [`LocalMarks::admits_private`] for its connection, the host it dials ([`host_of`]) and the
/// row's hosts, and no fallback reference. A fallback item is not compared with the row (only
/// the connection's own item is), so its binding could name a host the person never marked.
///
/// What this cannot check: the sealed item names hosts, not the connection it was made for
/// (`bma-vault`'s binding has no connection field), so another item of the org bound to the
/// same marked hosts with `allow_private` would be accepted under this connection. Every dial
/// still stays on a host the person marked for this connection.
#[must_use]
pub fn local_dial(marks: &LocalMarks, request: &ExecRequest) -> bool {
    let connection = &request.connection;
    let no_fallback = connection
        .secret
        .as_ref()
        .is_none_or(|secret| secret.fallback.is_empty());
    no_fallback
        && host_of(request)
            .is_some_and(|host| marks.admits_private(connection.id, &host, &connection.hosts))
}

/// The host a call reached: the URL's host for `http` and `mcp_http`, the row's one host for
/// `sql`. `None` when it cannot be read (nothing is recorded then).
///
/// Only `url` is read, borrowed: the request carries the whole body as base64, and a copy of it
/// here (twice per call: [`local_dial`], then the activity record) grew the daemon's peak by a
/// body's size. The executor parses the request strictly itself, before anything is dialed.
#[must_use]
pub fn host_of(request: &ExecRequest) -> Option<String> {
    match request.connection.kind {
        Kind::Http | Kind::McpHttp => {
            let url = request.request.get("url")?.as_str()?;
            Some(BoundUrl::parse(url).ok()?.host().to_string())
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

#[cfg(test)]
#[path = "hook_tests.rs"]
mod tests;
