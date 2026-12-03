//! Upstream MCP sessions in the pool (slice 19). The upstream's `mcp-session-id` lives in the pool
//! entry, keyed by org, project, connection and secret version, and the executor replays it on
//! every exchange of that key. It never reaches a result: the broker keeps it out of the
//! response headers and hands it over apart (`Fetched::upstream_session`).
//!
//! 1. The app is the MCP client and sends `initialize` itself; the id its answer names is kept
//!    in the entry. An upstream that answers `initialize` without one is stateless.
//! 2. A session error is re-initialized once: a `404` to an exchange that carried an id (the
//!    session expired), or a `400` to a `POST` that carried none on an entry that is not
//!    stateless (another replica's or a drained entry). The executor runs `initialize` and
//!    `notifications/initialized` itself, then sends the exchange once more.
//! 3. A `DELETE` ends the session: the entry forgets its id.
//!
//! The handshake is the executor's own protocol traffic to the bound host, with the same
//! credential; the call's gate and approval bind the caller's exchange, which is sent as built.

use ::http::Method;
use bma_broker::pool::{Pooled, Scoped, SecretVersion};
use bma_broker::{Fetched, Refusal, SESSION_HEADER};
use bma_types::{ConnectionId, ItemId, OrgId};
use bytes::Bytes;
use serde_json::{Value, json};

use crate::executor::Executor;
use crate::http::{self, Prepared};
use crate::message::ExecRequest;

/// The protocol version the handshake asks for when the caller named none.
pub const DEFAULT_PROTOCOL: &str = "2025-06-18";

/// An upstream MCP session's key.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct McpKey {
    /// The org.
    pub org: OrgId,
    /// The project's UUID.
    pub project: String,
    /// The connection.
    pub connection: ConnectionId,
    /// The secret and its version, or none.
    pub secret: Option<SecretVersion>,
}

impl Scoped for McpKey {
    fn org(&self) -> OrgId {
        self.org
    }

    fn connection(&self) -> ConnectionId {
        self.connection
    }

    fn item(&self) -> Option<ItemId> {
        self.secret.map(|secret| secret.item)
    }
}

/// A pool entry: the upstream's session id, once it named one.
#[derive(Debug, Default)]
pub struct McpSession {
    id: Option<String>,
    stateless: bool,
}

impl Pooled for McpSession {}

/// The key of `request` once `prepared` resolved its secret.
#[must_use]
pub fn key(request: &ExecRequest, prepared: &Prepared) -> McpKey {
    McpKey {
        org: request.org,
        project: request.project.id.clone(),
        connection: request.connection.id,
        secret: prepared.resolved.as_ref().map(|resolved| SecretVersion {
            item: resolved.item_id,
            version: resolved.version,
        }),
    }
}

/// The JSON-RPC `method` of a body, when it is one request object.
#[must_use]
pub fn method_of(body: &[u8]) -> Option<String> {
    let value: Value = serde_json::from_slice(body).ok()?;
    value.get("method")?.as_str().map(str::to_owned)
}

/// Sends `prepared` in `session` with its id, and on a session error one new handshake and one
/// resend.
///
/// # Errors
///
/// The broker's refusal, or the handshake's.
pub async fn send(
    exec: &Executor,
    request: &ExecRequest,
    prepared: &mut Prepared,
    session: &mut McpSession,
) -> Result<Fetched, Refusal> {
    let method = method_of(&prepared.body);
    let initialize = method.as_deref() == Some("initialize");
    if prepared.method == Method::DELETE {
        let fetched = with_id(exec, request, prepared, session.id.clone()).await;
        session.id = None;
        return fetched;
    }
    // A new `initialize` starts a new session: it carries no id.
    let sent = if initialize { None } else { session.id.clone() };
    let fetched = with_id(exec, request, prepared, sent.clone()).await?;
    remember(session, &fetched, initialize);
    let expired = fetched.status == 404 && sent.is_some();
    let missing = fetched.status == 400
        && sent.is_none()
        && !session.stateless
        && prepared.method == Method::POST;
    if initialize || !(expired || missing) {
        return Ok(fetched);
    }
    drop(fetched);
    session.id = None;
    handshake(exec, request, prepared, session).await?;
    let fetched = with_id(exec, request, prepared, session.id.clone()).await?;
    remember(session, &fetched, false);
    Ok(fetched)
}

fn remember(session: &mut McpSession, fetched: &Fetched, initialize: bool) {
    match &fetched.upstream_session {
        Some(id) => session.id = Some(id.clone()),
        None if initialize && (200..300).contains(&fetched.status) => session.stateless = true,
        None => {}
    }
}

/// Sends `prepared` with `mcp-session-id: id` when there is one. The header is written here
/// only: a caller's own is dropped before the canonical request is built.
async fn with_id(
    exec: &Executor,
    request: &ExecRequest,
    prepared: &mut Prepared,
    id: Option<String>,
) -> Result<Fetched, Refusal> {
    prepared
        .headers
        .retain(|(name, _)| !name.eq_ignore_ascii_case(SESSION_HEADER));
    if let Some(id) = id {
        prepared.headers.push((SESSION_HEADER.to_owned(), id));
    }
    let fetched = http::send(exec, request, prepared).await;
    prepared
        .headers
        .retain(|(name, _)| !name.eq_ignore_ascii_case(SESSION_HEADER));
    fetched
}

/// `initialize`, then `notifications/initialized`, on the call's URL and credential. The caller's
/// method, headers and body are put back after.
async fn handshake(
    exec: &Executor,
    request: &ExecRequest,
    prepared: &mut Prepared,
    session: &mut McpSession,
) -> Result<(), Refusal> {
    let version = prepared
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("mcp-protocol-version"))
        .map_or_else(|| DEFAULT_PROTOCOL.to_owned(), |(_, value)| value.clone());
    let saved = (
        prepared.method.clone(),
        std::mem::take(&mut prepared.headers),
        prepared.body.clone(),
    );
    prepared.method = Method::POST;
    prepared.headers = vec![
        ("content-type".into(), "application/json".into()),
        (
            "accept".into(),
            "application/json, text/event-stream".into(),
        ),
        ("mcp-protocol-version".into(), version.clone()),
    ];
    let outcome = async {
        prepared.body = Bytes::from(
            json!({
                "jsonrpc": "2.0", "id": "bma-initialize", "method": "initialize",
                "params": {
                    "protocolVersion": version,
                    "capabilities": {},
                    "clientInfo": { "name": "buffmyagent", "version": "1" }
                }
            })
            .to_string(),
        );
        let fetched = with_id(exec, request, prepared, None).await?;
        remember(session, &fetched, true);
        drain(fetched).await?;
        prepared.body = Bytes::from(
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }).to_string(),
        );
        let fetched = with_id(exec, request, prepared, session.id.clone()).await?;
        drain(fetched).await
    }
    .await;
    (prepared.method, prepared.headers, prepared.body) = saved;
    outcome
}

/// Reads a handshake answer to its end, so its connection can carry the next request.
async fn drain(fetched: Fetched) -> Result<(), Refusal> {
    fetched
        .body
        .collect()
        .await
        .map(drop)
        .map_err(Refusal::from)
}
