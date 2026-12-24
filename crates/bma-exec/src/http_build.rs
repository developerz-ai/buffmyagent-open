//! Steps 2 to 6 of the `http` kind (slice 09): the URL, the scope, the secret, the binding and
//! the canonical request, in that fixed order. [`http::prepare_with`](crate::http::prepare_with)
//! runs the gate after them; a batch step whose policy is `resolved` stops here (slice 19).

use std::collections::BTreeMap;
use std::time::Instant;

use bma_broker::{Binding, BoundUrl, Refusal};
use bma_resolve::Resolved;
use bytes::Bytes;
use http::Method;

use crate::executor::elapsed_ms;
use crate::http::take_body;
use crate::message::{ExecRequest, HttpRequest};
use crate::secret;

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
    // No body on a safe method, before the secret (review round 4, 2).
    crate::wire::no_body_on_safe(&method, &body).map_err(fail)?;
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
    // 5b. A sealed form (104/27): a sealed field's placeholder outside its rule refuses the
    // call, a plain one is filled, and the scope and the binding judge the filled request.
    let (url, headers, body, fields) = match resolved.as_ref().and_then(|r| r.form.as_ref()) {
        Some(form) => {
            let filled = crate::form::fill(form, &method, url, http.headers, body).map_err(fail)?;
            let scope = &request.connection.scope;
            scope
                .check(&method, &filled.url)
                .map_err(|code| fail(code.into()))?;
            binding
                .check(&filled.url)
                .map_err(|code| fail(code.into()))?;
            crate::wire::no_body_on_safe(&method, &filled.body).map_err(fail)?;
            (filled.url, filled.headers, filled.body, filled.fields)
        }
        None => (url, http.headers, body, BTreeMap::new()),
    };
    // 6. The canonical request, from what will be sent (the caller's headers after the deny
    // list, without what the injection or the form's rules write, and the plain values the form's
    // call uses, by name).
    let reserved = crate::wire::reserved_headers(resolved.as_ref());
    let (canonical, hash) =
        crate::wire::canonical_http(request, &method, &url, &headers, &reserved, &body, fields)
            .map_err(fail)?;
    Ok(Built {
        method,
        url,
        headers,
        body,
        resolved,
        binding,
        canonical,
        hash,
        resolve_ms,
    })
}
