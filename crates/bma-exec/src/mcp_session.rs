//! Upstream MCP sessions in the pool (slice 19). The upstream's `mcp-session-id` lives in the pool
//! entry, keyed by org, project, connection, secret version, proxy (slice 20, step 10), the
//! server's URL and the connection's plain values, and the executor replays it on every exchange
//! of that key: a session belongs to the server that named it, opened through one network path
//! with one set of values. A redirect to another server takes no id along, and an id that server
//! names is not kept. It never reaches a result: the broker keeps it out of the
//! response headers and hands it over apart (`Fetched::upstream_session`).
//!
//! 1. The app is the MCP client and sends `initialize` itself; the id its answer names is kept
//!    in the entry. An upstream that answers `initialize` without one is stateless.
//! 2. A session error is re-initialized once: a `404` to an exchange that carried an id (the
//!    session expired), or a `400` to a `POST` that carried none on an entry that is not
//!    stateless (another replica's or a drained entry). The executor runs `initialize` and
//!    `notifications/initialized` itself, then sends the exchange once more.
//! 3. A `DELETE` ends the session: the entry forgets its id.
//! 4. An exchange whose approval was spent is written at most once (review round 4, 3). After a
//!    session error the executor still runs its handshake, so the entry has a session for the
//!    next call, but it does not send the exchange again: the call is refused
//!    `X_HELPER_APPROVAL_REFUSED`, `approval_spent`, and the app asks the person again. An
//!    approved exchange that lands on an entry without a session at a stateful upstream costs
//!    that one approval.
//!
//! The handshake is the executor's own protocol traffic: two messages it writes itself
//! (`initialize`, `notifications/initialized`), to the call's URL, with the call's credential.
//! It carries no proof of its own and is bound by none. It runs only after an exchange that
//! passed its gate (for an approved one, after its approval was spent) met a session error.
//! What the gate and the approval bind is the caller's exchange, which is sent as built.

use ::http::Method;
use bma_broker::pool::{Pooled, ProxyKey, Scoped, SecretVersion};
use bma_broker::{BoundUrl, Fetched, ProxyHop, Refusal, SESSION_HEADER, sent};
use bma_types::{ConnectionId, ItemId, OrgId};
use bytes::Bytes;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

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
    /// The call's proxy, as the HTTP pool keys it; `None` for a direct call.
    pub proxy: Option<ProxyKey>,
    /// SHA-256 over the server's URL and the connection's plain values, names included: what
    /// the server knows the session by. A digest, so that no `Debug` shows a query or a value.
    pub place: [u8; 32],
}

impl Scoped for McpKey {
    fn org(&self) -> OrgId {
        self.org
    }

    fn connection(&self) -> ConnectionId {
        self.connection
    }

    fn items(&self) -> impl Iterator<Item = ItemId> + '_ {
        let proxy = self.proxy.as_ref().and_then(|proxy| proxy.item);
        self.secret
            .map(|secret| secret.item)
            .into_iter()
            .chain(proxy)
    }
}

/// A pool entry: the upstream's session id, once it named one.
#[derive(Debug, Default)]
pub struct McpSession {
    id: Option<String>,
    stateless: bool,
}

impl Pooled for McpSession {}

/// The key of `request` once `prepared` resolved its secret, sent through `hop`.
#[must_use]
pub fn key(request: &ExecRequest, prepared: &Prepared, hop: Option<&ProxyHop<'_>>) -> McpKey {
    McpKey {
        org: request.org,
        project: request.project.id.clone(),
        connection: request.connection.id,
        secret: prepared.resolved.as_ref().map(|resolved| SecretVersion {
            item: resolved.item_id,
            version: resolved.version,
        }),
        proxy: hop.map(ProxyHop::pool_key),
        place: place(request, &prepared.url),
    }
}

/// [`McpKey::place`]: each part after its length, so that no two sets of parts read the same.
fn place(request: &ExecRequest, url: &BoundUrl) -> [u8; 32] {
    let fields = request.connection.fields.iter();
    let parts = std::iter::once(url.as_str())
        .chain(fields.flat_map(|(name, value)| [name.as_str(), value.as_str()]));
    let mut hash = Sha256::new();
    for part in parts {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    hash.finalize().into()
}

/// The JSON-RPC `method` of a body, when it is one request object.
#[must_use]
pub fn method_of(body: &[u8]) -> Option<String> {
    let value: Value = serde_json::from_slice(body).ok()?;
    value.get("method")?.as_str().map(str::to_owned)
}

/// Sends `prepared` in `session` with its id, and on a session error one new handshake and one
/// resend; every exchange through `hop`, the proxy the session's key names. A call whose
/// approval was spent sends its exchange once: after a session error the handshake still runs,
/// for the next call, and this one is the refusal `approval_spent`.
///
/// # Errors
///
/// The broker's refusal, or the handshake's.
pub async fn send(
    exec: &Executor,
    request: &ExecRequest,
    prepared: &mut Prepared,
    session: &mut McpSession,
    hop: Option<&ProxyHop<'_>>,
) -> Result<Fetched, Refusal> {
    let via = Via { exec, request, hop };
    let method = method_of(&prepared.body);
    let initialize = method.as_deref() == Some("initialize");
    if prepared.method == Method::DELETE {
        let fetched = via.with_id(prepared, session.id.clone()).await;
        session.id = None;
        return fetched;
    }
    // A new `initialize` starts a new session: it carries no id.
    let known = if initialize { None } else { session.id.clone() };
    let fetched = via.with_id(prepared, known.clone()).await?;
    remember(session, &fetched, &prepared.url, initialize);
    let expired = fetched.status == 404 && known.is_some();
    let missing = fetched.status == 400
        && known.is_none()
        && !session.stateless
        && prepared.method == Method::POST;
    if initialize || !(expired || missing) {
        return Ok(fetched);
    }
    drop(fetched);
    session.id = None;
    // Watched on its own: what the upstream answered the caller's exchange stays the call's status.
    let (opened, _) = sent::watch(Box::pin(handshake(&via, prepared, session))).await;
    // Step 7b ran: with an approval, it is spent, and it covered the exchange just refused.
    if request.approval.is_some() {
        return Err(crate::hooks::spent());
    }
    opened?;
    let fetched = via.with_id(prepared, session.id.clone()).await?;
    remember(session, &fetched, &prepared.url, false);
    Ok(fetched)
}

/// Keeps the id an answer names, when the server at `url` gave it and not one it redirected to.
fn remember(session: &mut McpSession, fetched: &Fetched, url: &BoundUrl, initialize: bool) {
    let own = BoundUrl::parse(&fetched.final_url)
        .is_ok_and(|landed| landed.authority() == url.authority());
    match fetched.upstream_session.as_ref().filter(|_| own) {
        Some(id) => session.id = Some(id.clone()),
        None if initialize && (200..300).contains(&fetched.status) => session.stateless = true,
        None => {}
    }
}

/// What every exchange of one call is sent with.
struct Via<'v, 'h> {
    exec: &'v Executor,
    request: &'v ExecRequest,
    hop: Option<&'v ProxyHop<'h>>,
}

impl Via<'_, '_> {
    /// Sends `prepared` with `mcp-session-id: id` when there is one. The header is written
    /// here only: a caller's own is dropped before the canonical request is built.
    async fn with_id(
        &self,
        prepared: &mut Prepared,
        id: Option<String>,
    ) -> Result<Fetched, Refusal> {
        prepared
            .headers
            .retain(|(name, _)| !name.eq_ignore_ascii_case(SESSION_HEADER));
        if let Some(id) = id {
            prepared.headers.push((SESSION_HEADER.to_owned(), id));
        }
        let fetched = http::send(self.exec, self.request, prepared, self.hop).await;
        prepared
            .headers
            .retain(|(name, _)| !name.eq_ignore_ascii_case(SESSION_HEADER));
        fetched
    }
}

/// `initialize`, then `notifications/initialized`, on the call's URL and credential. The caller's
/// method, headers and body are put back after.
async fn handshake(
    via: &Via<'_, '_>,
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
        let fetched = via.with_id(prepared, None).await?;
        remember(session, &fetched, &prepared.url, true);
        drain(fetched).await?;
        prepared.body = Bytes::from(
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }).to_string(),
        );
        let fetched = via.with_id(prepared, session.id.clone()).await?;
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
