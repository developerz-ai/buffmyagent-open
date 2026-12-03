//! The `http` kind (slice 09): the model picks URL, params and body, the executor adds the
//! credential. [`prepare`] runs steps 2 to 7b in their fixed order; [`send`] is step 8 through
//! `Broker::fetch`, the only HTTP client; `output::finish` is step 9. `mcp_http` reuses all three.

use std::time::{Instant, SystemTime};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_broker::{Binding, BoundUrl, Call, Credential, Fetched, Limits, Refusal, filter_request};
use bma_resolve::Resolved;
use bma_types::Code;
use bytes::Bytes;
use http::Method;

use crate::executor::{Executor, elapsed_ms};
use crate::hooks::{GateInput, GateOutcome};
use crate::message::{ExecRequest, HttpRequest};
use crate::result::ExecResult;
use crate::{check, output, secret};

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
    prepare_with(exec, request, http, None, || async {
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
    .await
}

/// [`prepare`] with step 4 supplied by the caller: `mcp_http` resolves an upstream OAuth token
/// from custody and checks a reference placeholder there. `resolve` runs in step 4's place,
/// after the URL and scope checks and before anything is built with the secret. `body` is the
/// body already decoded by the caller (decoded once, the same bytes gated and sent); `None`
/// decodes the request's `body_b64` here.
pub async fn prepare_with<F, Fut>(
    exec: &Executor,
    request: &ExecRequest,
    mut http: HttpRequest,
    body: Option<Bytes>,
    resolve: F,
) -> Result<Prepared, (Refusal, Option<String>)>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<Option<Resolved>, Refusal>>,
{
    let fail = |refusal: Refusal| (refusal, None);
    // 2. The URL, parsed once and used from here on.
    let url = BoundUrl::parse(&http.url).map_err(|code| fail(code.into()))?;
    // 3. The connection's scope.
    let method = bma_broker::method::parse(&http.method).map_err(|code| fail(code.into()))?;
    request
        .connection
        .scope
        .check(&method, &url)
        .map_err(|code| fail(code.into()))?;
    let body = match body {
        Some(body) => body,
        None => take_body(&mut http).map_err(fail)?,
    };
    // 4. The secret and its sealed binding.
    let started = Instant::now();
    let resolved = resolve().await.map_err(fail)?;
    let resolve_ms = elapsed_ms(started);
    // 5. The sealed binding admits the URL: before anything is built with the secret.
    let binding = match &resolved {
        Some(resolved) => resolved.binding.clone(),
        None => secret::row_binding(request).map_err(fail)?,
    };
    binding.check(&url).map_err(|code| fail(code.into()))?;
    // 6. The canonical request, from what will be sent (the caller's headers after the deny
    // list, without what the injection writes).
    let reserved = resolved
        .as_ref()
        .map(|r| r.inject.reserved_headers())
        .unwrap_or_default();
    let reserved: Vec<&str> = reserved.iter().map(String::as_str).collect();
    let (kept, _) = filter_request(&http.headers, &reserved).map_err(fail)?;
    let pairs: Vec<(&str, &str)> = kept
        .iter()
        .filter_map(|(name, value)| Some((name.as_str(), value.to_str().ok()?)))
        .collect();
    let context = check::context(request).map_err(fail)?;
    let canonical = bma_canon::http_request(&context, method.as_str(), url.as_str(), &pairs, &body)
        .map_err(|fault| fail(Refusal::from(Code::CanonicalInvalid).with_cause(fault.field())))?;
    let hash = canonical
        .hash()
        .map_err(|fault| fail(Refusal::from(Code::CanonicalInvalid).with_cause(fault.field())))?
        .to_hex();
    let with_hash = |refusal: Refusal| (refusal, Some(hash.clone()));
    // 7. The gate, then 7b: an approval's nonce is spent before anything is sent.
    let tags = resolved.as_ref().map(|r| r.tags.as_slice()).unwrap_or(&[]);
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
            body: Some(&body),
        })
        .map_err(with_hash)?;
    if request.approval.is_some() {
        exec.parts
            .approvals
            .consume(request.org, &request.nonce, request.exp)
            .map_err(|code| with_hash(code.into()))?;
    }
    Ok(Prepared {
        method,
        url,
        headers: http.headers,
        body,
        resolved,
        binding,
        request_hash: hash,
        gate,
        resolve_ms,
    })
}

/// Step 8: inject, send through the broker, redact as the body is read.
///
/// # Errors
///
/// The broker's refusal, scrubbed.
pub async fn send(
    exec: &Executor,
    request: &ExecRequest,
    prepared: &Prepared,
) -> Result<Fetched, Refusal> {
    let credential = prepared.resolved.as_ref().map(|resolved| Credential {
        injection: &resolved.inject,
        secret: &resolved.secret,
    });
    exec.parts
        .broker
        .fetch(Call {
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
            session_tainted: request.session_tainted,
            time: SystemTime::now(),
        })
        .await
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
    match send(exec, request, &prepared).await {
        Ok(fetched) => output::finish(exec, request, &prepared, fetched, started).await,
        Err(refusal) => output::refused(request, &refusal, Some(prepared.request_hash)),
    }
}
