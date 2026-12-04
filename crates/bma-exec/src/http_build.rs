//! Steps 2 to 6 of the `http` kind (slice 09): the URL, the scope, the secret, the binding and
//! the canonical request, in that fixed order. [`http::prepare_with`](crate::http::prepare_with)
//! runs the gate after them; a batch step whose policy is `resolved` stops here (slice 19).

use std::time::Instant;

use bma_broker::{Binding, BoundUrl, Refusal, filter_request};
use bma_resolve::Resolved;
use bma_types::Code;
use bytes::Bytes;
use http::Method;

use crate::executor::elapsed_ms;
use crate::http::take_body;
use crate::message::{ExecRequest, HttpRequest};
use crate::{check, secret};

/// A call built through step 6: what it sends and its request hash, before the gate.
pub(crate) struct Built {
    pub method: Method,
    pub url: BoundUrl,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
    pub resolved: Option<Resolved>,
    pub binding: Binding,
    pub canonical: bma_canon::CanonicalRequest,
    pub hash: String,
    pub resolve_ms: u64,
}

/// Steps 2 to 6 (the URL, the scope, the secret, the binding, the canonical request). A batch
/// step whose policy is `resolved` stops here (slice 19).
pub(crate) async fn build_with<F, Fut>(
    request: &ExecRequest,
    mut http: HttpRequest,
    body: Option<Bytes>,
    resolve: F,
) -> Result<Built, (Refusal, Option<String>)>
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
    // A body on a safe method has no defined meaning: an upstream may act on it, or read it as
    // the start of the next request on a pooled connection. Refused before the secret, for
    // every profile (review round 4, 2).
    if method.is_safe() && !body.is_empty() {
        return Err(fail(
            Refusal::from(Code::BrokerRequestInvalid).with_cause("body_shape"),
        ));
    }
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
    Ok(Built {
        method,
        url,
        headers: http.headers,
        body,
        resolved,
        binding,
        canonical,
        hash,
        resolve_ms,
    })
}
