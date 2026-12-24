//! The `mcp_http` kind (slice 11): one raw MCP transport exchange (`POST`, `GET` or `DELETE`),
//! run as the `http` kind ([`http::prepare_with`], [`http::send`]) with these differences.
//!
//! 1. Before step 2, the reference placeholder of `fetchFor` ([`placeholder_ref`]) is found and
//!    its header removed; the connection's reference anywhere else refuses the call.
//! 2. Only the caller headers MCP needs pass ([`PASSED_HEADERS`]); every other one, the caller's
//!    own `authorization` included, is dropped with a `header_dropped` warning.
//! 3. Step 4: a connection whose secret is a token set in this executor's OAuth custody gets the
//!    access token alone, bound to the resource host alone, refreshed first when it expires
//!    within 60 s. When the connector's binding item carries signed gates, that refresh waits
//!    until the call's gate passed and its approval is spent: a refused call posts nothing to
//!    the token endpoint. A sealed `oauth_access_token` item in the request is refused: only custody
//!    knows which part of a set may go where. Then the placeholder's header must be the one the
//!    sealed injection writes.
//! 4. A 401 on a custodied token refreshes it once and sends the same request again, to the same
//!    URL. A call whose approval was spent is not sent again: the token is refreshed for the
//!    next call and this one is refused `X_HELPER_APPROVAL_REFUSED`, `approval_spent` (an
//!    approval covers one transmission; [`mcp_session`] holds the same for a session error).
//!    `WWW-Authenticate` is never read: nothing it names is dialed. A refresh, before the
//!    call or after a 401, goes to the token endpoint through the call's proxy (slice 20): a
//!    proxy that fails refuses the call, and direct only with `fallback_direct`, which the
//!    result then flags `proxy_fallback_used` whichever way the call itself went.
//! 5. A `text/event-stream` answer is read to its end or the call's deadline and returned as one
//!    body; a timeout ends the stream instead of refusing the call.
//! 6. The upstream's `mcp-session-id` never reaches a result. The broker's response allow list
//!    already drops it, and the result headers are filtered again here so a wider allow list
//!    cannot return it. The session pool keeps it in its entry and replays it
//!    ([`mcp_session`](crate::mcp_session), slice 19).
//!
//! The canonical request is `bma_canon::http_request` over what is sent: the method, the URL,
//! the headers left after 1 and 2 (the credential the broker writes is not among them) and the
//! body's exact bytes. So an approval of an MCP exchange binds the JSON-RPC body as sent.

use std::time::Instant;

use bma_broker::{Injection, ProxyHop, Refusal};
use bma_types::Code;

use bma_broker::pool::{Acquire, Checkout};

use crate::executor::{Executor, elapsed_ms};
use crate::http::{self, Prepared};
use crate::mcp_answer::{finish, flagged};
use crate::mcp_session::{self, McpSession};
use crate::message::ExecRequest;
use crate::oauth::call::{self, CallToken};
use crate::pools::full;
use crate::result::{ExecResult, ExecWarning};
use crate::{egress, hooks, output, placeholder_ref, secret};

/// The caller headers an MCP exchange may carry. `mcp-method` and `mcp-name` repeat the body's method
/// and tool: a server of the current protocol refuses a request without them, or where they differ
/// from the body.
pub const PASSED_HEADERS: [&str; 6] = [
    "mcp-protocol-version",
    "mcp-method",
    "mcp-name",
    "accept",
    "content-type",
    "last-event-id",
];

/// The upstream's session id header: never returned.
pub const SESSION_HEADER: &str = "mcp-session-id";

/// Keeps [`PASSED_HEADERS`] and answers a warning for each header dropped.
fn keep_mcp_headers(headers: &mut Vec<(String, String)>) -> Vec<ExecWarning> {
    let mut dropped = Vec::new();
    headers.retain(|(name, _)| {
        let lower = name.to_ascii_lowercase();
        let keep = PASSED_HEADERS.contains(&lower.as_str());
        if !keep {
            dropped.push(ExecWarning::HeaderDropped { header: lower });
        }
        keep
    });
    dropped
}

/// Runs one MCP transport exchange on its kind request `call`, already parsed (moved out of
/// `request`). The body is decoded once: the same buffer is read for the placeholder, gated and
/// sent. A `GET` or `DELETE` carries none.
pub async fn run(
    exec: &Executor,
    request: &ExecRequest,
    mut call: crate::message::HttpRequest,
) -> ExecResult {
    if !matches!(call.method.as_str(), "POST" | "GET" | "DELETE") {
        let refusal = Refusal::from(Code::HostMethodNotAllowed);
        return ExecResult::refusal(&request.id, &refusal);
    }
    let body = match http::take_body(&mut call) {
        Ok(body) => body,
        Err(refusal) => return ExecResult::refusal(&request.id, &refusal),
    };
    if call.method != "POST" && !body.is_empty() {
        let refusal = Refusal::from(Code::BrokerRequestInvalid).with_cause("body_shape");
        return ExecResult::refusal(&request.id, &refusal);
    }
    let placeholder =
        match placeholder_ref::take(&request.connection, &mut call.headers, &call.url, &body) {
            Ok(found) => found,
            Err(refusal) => return ExecResult::refusal(&request.id, &refusal),
        };
    let dropped = keep_mcp_headers(&mut call.headers);
    let mut token: Option<CallToken> = None;
    let (slot, placeholder) = (&mut token, &placeholder);
    let resolve = move || async move {
        let resolved = match call::call_token(exec, request).await? {
            Some((custodied, resolved)) => {
                *slot = Some(custodied);
                Some(resolved)
            }
            None => secret::resolve(exec, request).await?,
        };
        if let Some(resolved) = &resolved {
            if resolved.inject == Injection::OauthAccessToken && slot.is_none() {
                return Err(Refusal::from(Code::SecretFormatUnsupported)
                    .with_cause("oauth token set outside custody"));
            }
            placeholder_ref::check(placeholder.as_ref(), &resolved.inject)?;
        } else if placeholder.is_some() {
            return Err(Code::SecretReferenceInvalid.into());
        }
        Ok(resolved)
    };
    let prepared = http::prepare_with(exec, request, call, Some(body), resolve).await;
    let mut prepared = match prepared {
        Ok(prepared) => prepared,
        Err((refusal, hash)) => {
            let refused = output::refused(request, &refusal, hash);
            return flagged(refused, token.as_ref().is_some_and(|t| t.fallback));
        }
    };
    let started = Instant::now();
    let hash = Some(prepared.request_hash.clone());
    // Slice 20: resolved after the target's binding admitted the URL, as for `http`.
    let login = match egress::login(exec, request).await {
        Ok(login) => login,
        Err(refusal) => return output::refused(request, &refusal, hash),
    };
    let hop = match egress::hop(request, login.as_ref()) {
        Ok(hop) => hop,
        Err(refusal) => return output::refused(request, &refusal, hash),
    };
    let pool = &exec.pools.mcp;
    let opened = pool
        .acquire(
            mcp_session::key(request, &prepared, hop.as_ref()),
            || async { Ok::<_, Refusal>(McpSession::default()) },
        )
        .await;
    let Checkout {
        lease,
        conn: mut session,
        ..
    } = match opened {
        Ok(checkout) => checkout,
        Err(Acquire::Full { retry_after }) => {
            let refusal = full(Code::HostTimeout, retry_after);
            return output::refused(request, &refusal, hash);
        }
        Err(Acquire::Open(refusal)) => return output::refused(request, &refusal, hash),
    };
    // 7b, with the session held: a full session pool above kept the approval (R3-3).
    if let Err(refusal) = crate::hooks::spend_approval(exec, request, Code::HostTimeout).await {
        lease.release(session);
        return output::refused(request, &refusal, hash);
    }
    let via = Exchange {
        token,
        dropped,
        hop: hop.as_ref(),
    };
    let result = exchange(exec, request, &mut prepared, &mut session, via).await;
    lease.release(session);
    let mut result = crate::hooks::after_spend(request, result);
    result.timing_ms.dial = elapsed_ms(started);
    result
}

/// What one exchange carries besides the request.
struct Exchange<'a, 'h> {
    /// The custodied token it used, if any.
    token: Option<CallToken>,
    /// The caller headers dropped.
    dropped: Vec<ExecWarning>,
    /// The call's proxy.
    hop: Option<&'a ProxyHop<'h>>,
}

/// Sends the exchange in `session`, refreshes a custodied token once on a 401, and reads the
/// answer. Runs after the gate and the spent approval: a refresh held back for them goes first.
async fn exchange(
    exec: &Executor,
    request: &ExecRequest,
    prepared: &mut Prepared,
    session: &mut McpSession,
    via: Exchange<'_, '_>,
) -> ExecResult {
    let Exchange {
        mut token,
        dropped,
        hop,
    } = via;
    let hash = Some(prepared.request_hash.clone());
    let started = Instant::now();
    if let Some(custodied) = token.as_mut().filter(|token| token.refresh_due) {
        match call::after_gate(exec, custodied, hop).await {
            Ok(fresh) => prepared.resolved = Some(fresh),
            Err(refusal) => return output::refused(request, &refusal, hash),
        }
    }
    // A refresh that went direct is the egress the call used, whatever its own fetch did.
    let mut fallback = token.as_ref().is_some_and(|t| t.fallback);
    let mut fetched = match mcp_session::send(exec, request, prepared, session, hop).await {
        Ok(fetched) => fetched,
        Err(refusal) => return flagged(output::refused(request, &refusal, hash), fallback),
    };
    if let (401, Some(custodied)) = (fetched.status, &token) {
        let refused = |refusal: &Refusal, fallback| {
            flagged(output::refused(request, refusal, hash.clone()), fallback)
        };
        match call::after_unauthorized(exec, custodied, hop).await {
            Ok(Some((fresh, direct))) => {
                drop(fetched);
                fallback |= direct;
                // The approval covered the transmission the upstream just refused.
                if request.approval.is_some() {
                    return refused(&hooks::spent(), fallback);
                }
                prepared.resolved = Some(fresh);
                fetched = match mcp_session::send(exec, request, prepared, session, hop).await {
                    Ok(fetched) => fetched,
                    Err(refusal) => return refused(&refusal, fallback),
                };
            }
            Ok(None) => {}
            Err(refusal) => return refused(&refusal, fallback),
        }
    }
    let result = finish(exec, request, prepared, fetched, dropped, started).await;
    flagged(result, fallback)
}
