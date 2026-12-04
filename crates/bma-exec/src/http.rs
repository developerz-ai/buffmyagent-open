//! The `http` kind (slice 09): the model picks URL, params and body, the executor adds the
//! credential. [`prepare`] runs steps 2 to 7b in their fixed order; [`send`] is step 8 through
//! `Broker::fetch_pooled`, the only HTTP client, behind the connection's breaker; `output::finish` is step 9. `mcp_http` reuses all three.

use std::time::{Instant, SystemTime};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_broker::{Binding, BoundUrl, Call, Credential, Fetched, Limits, ProxyHop, Refusal};
use bma_resolve::Resolved;
use bma_types::Code;
use bytes::Bytes;
use http::Method;

use crate::executor::Executor;
use crate::hooks::{GateInput, GateOutcome};
use crate::message::{ExecRequest, HttpRequest};
use crate::pools::breaker_open;
use crate::result::ExecResult;
use crate::{egress, output, secret};
use bma_broker::pool::{HttpScope, SecretVersion};

pub(crate) use crate::http_build::{Built, build_with};

/// A call that passed steps 2 to 7b: everything step 8 needs, and the hash it was approved by.
pub struct Prepared {
    /// The method.
    pub method: Method,
    /// The URL, parsed once.
    pub url: BoundUrl,
    /// The caller's headers.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Bytes,
    /// The resolved secret, if the connection has one.
    pub resolved: Option<Resolved>,
    /// The binding enforced: the sealed one, or the row's for a connection without a secret.
    pub binding: Binding,
    /// Hex SHA-256 of the canonical request.
    pub request_hash: String,
    /// The gate's decision.
    pub gate: GateOutcome,
    /// Milliseconds spent resolving.
    pub resolve_ms: u64,
}

/// The kind's request, strictly.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID`.
pub fn parse_request(request: &ExecRequest) -> Result<HttpRequest, Refusal> {
    serde_json::from_value(request.request.clone())
        .map_err(|_| Refusal::from(Code::BrokerRequestInvalid).with_cause("request"))
}

/// The kind's request, strictly, taking `raw` by value: its strings (the base64 body among them)
/// are moved, not copied.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID`.
pub fn parse_owned(raw: serde_json::Value) -> Result<HttpRequest, Refusal> {
    serde_json::from_value(raw)
        .map_err(|_| Refusal::from(Code::BrokerRequestInvalid).with_cause("request"))
}

/// Decodes and removes `body_b64`: the base64 text is dropped as soon as it is decoded, so a
/// large body is held once. No body is an empty one.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID`, cause `body_b64`.
pub fn take_body(http: &mut HttpRequest) -> Result<Bytes, Refusal> {
    match http.body_b64.take() {
        Some(text) => URL_SAFE_NO_PAD
            .decode(text.as_bytes())
            .map(Bytes::from)
            .map_err(|_| Refusal::from(Code::BrokerRequestInvalid).with_cause("body_b64")),
        None => Ok(Bytes::new()),
    }
}

/// Steps 2 to 7b. Returns the refusal and, once step 6 ran, the request hash.
pub async fn prepare(
    exec: &Executor,
    request: &ExecRequest,
    http: HttpRequest,
) -> Result<Prepared, (Refusal, Option<String>)> {
    let prepared = prepare_with(exec, request, http, None, || async {
        let resolved = secret::resolve(exec, request).await?;
        // An OAuth token set comes only from custody (`mcp_http`): sealed in the request, its
        // whole value (refresh token included) would be sent as the bearer.
        if resolved
            .as_ref()
            .is_some_and(|r| r.inject == bma_broker::Injection::OauthAccessToken)
        {
            return Err(Refusal::from(Code::SecretFormatUnsupported));
        }
        Ok(resolved)
    })
    .await?;
    // 7b. The pool is checked out inside the broker's send, after this: a full one answers
    // `approval_spent` ([`crate::hooks::after_spend`]).
    crate::hooks::spend_approval(exec, request, Code::HostTimeout)
        .await
        .map_err(|refusal| (refusal, Some(prepared.request_hash.clone())))?;
    Ok(prepared)
}

/// Steps 2 to 7 of [`prepare`] (7b, the approval, is the caller's) supplied by the caller: `mcp_http` resolves an upstream OAuth token
/// from custody and checks a reference placeholder there. `resolve` runs in step 4's place,
/// after the URL and scope checks and before anything is built with the secret. `body` is the
/// body already decoded by the caller (decoded once, the same bytes gated and sent); `None`
/// decodes the request's `body_b64` here.
pub async fn prepare_with<F, Fut>(
    exec: &Executor,
    request: &ExecRequest,
    http: HttpRequest,
    body: Option<Bytes>,
    resolve: F,
) -> Result<Prepared, (Refusal, Option<String>)>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<Option<Resolved>, Refusal>>,
{
    let built = build_with(request, http, body, resolve).await?;
    let Built {
        method,
        url,
        headers,
        body,
        resolved,
        binding,
        canonical,
        hash,
        resolve_ms,
    } = built;
    let with_hash = |refusal: Refusal| (refusal, Some(hash.clone()));
    // 6b. A bulk item is at its place in the list its consent covers (slice 19).
    let list_hash = crate::bulk::bind(request, &hash).map_err(with_hash)?;
    // 7. The gate. 7b, spending an approval's nonce, is the caller's: `mcp_http` holds its
    // session first, so a full session pool keeps the approval (review round 3, R3-3).
    let tags = resolved.as_ref().map(|r| r.tags.as_slice()).unwrap_or(&[]);
    let header_names: Vec<String> = headers
        .iter()
        .map(|(name, _)| name.to_ascii_lowercase())
        .collect();
    let gate = exec
        .parts
        .gate
        .check(&GateInput {
            request,
            canonical: &canonical,
            tags,
            consent: &request.consent,
            approval: request.approval.as_ref(),
            sql_class: None,
            list_hash: list_hash.as_deref(),
            body: Some(&body),
            signed_gates: resolved.as_ref().and_then(|r| r.signed_gates.as_ref()),
            header_names: &header_names,
        })
        .map_err(with_hash)?;
    Ok(Prepared {
        method,
        url,
        headers,
        body,
        resolved,
        binding,
        request_hash: hash,
        gate,
        resolve_ms,
    })
}

/// Step 8: inject, send through the broker (through `hop`, the call's proxy, when it has one),
/// redact as the body is read.
///
/// # Errors
///
/// The broker's refusal, scrubbed.
pub async fn send(
    exec: &Executor,
    request: &ExecRequest,
    prepared: &Prepared,
    hop: Option<&ProxyHop<'_>>,
) -> Result<Fetched, Refusal> {
    let credential = prepared.resolved.as_ref().map(|resolved| Credential {
        injection: &resolved.inject,
        secret: &resolved.secret,
    });
    let (org, connection) = (request.org, request.connection.id);
    let breakers = &exec.pools.breakers;
    breakers
        .admit(org, connection)
        .map_err(|retry| breaker_open(Code::HostTimeout, retry))?;
    let scope = HttpScope {
        org,
        connection,
        secret: prepared.resolved.as_ref().map(|resolved| SecretVersion {
            item: resolved.item_id,
            version: resolved.version,
        }),
        // The broker keys a proxied connection by the hop's own `pool_key`.
        proxy: hop.map(ProxyHop::pool_key),
    };
    let fetched = exec
        .parts
        .broker
        .fetch_pooled(
            &exec.pools.http,
            &scope,
            Call {
                method: prepared.method.clone(),
                url: prepared.url.clone(),
                headers: prepared.headers.clone(),
                body: prepared.body.clone(),
                binding: &prepared.binding,
                scope: &request.connection.scope,
                credential,
                approval: request.approval.is_some(),
                gate_matched: prepared.gate.matched,
                limits: Limits::from(request.limits),
                session_tainted: request.session_tainted || request.tainted_input,
                time: SystemTime::now(),
            },
            hop,
        )
        .await;
    if let Some(failed) = crate::pools::http_outcome(&fetched) {
        breakers.record(org, connection, failed);
    }
    fetched
}

/// The `http` kind, steps 2 to 9.
pub async fn run(exec: &Executor, request: &ExecRequest) -> ExecResult {
    match parse_request(request) {
        Ok(http) => run_parsed(exec, request, http).await,
        Err(refusal) => ExecResult::refusal(&request.id, &refusal),
    }
}

/// [`run`] on a kind request already parsed ([`parse_owned`]).
pub async fn run_parsed(exec: &Executor, request: &ExecRequest, http: HttpRequest) -> ExecResult {
    let prepared = match prepare(exec, request, http).await {
        Ok(prepared) => prepared,
        Err((refusal, hash)) => return output::refused(request, &refusal, hash),
    };
    let started = Instant::now();
    let result = match egress::send(exec, request, &prepared).await {
        Ok(fetched) => output::finish(exec, request, &prepared, fetched, started).await,
        Err(refusal) => output::refused(request, &refusal, Some(prepared.request_hash)),
    };
    crate::hooks::after_spend(request, result)
}
