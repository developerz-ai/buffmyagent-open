//! [`Broker::fetch`]: one credentialed HTTP call, end to end. Every hop runs the same checks in
//! the same order, before a byte is sent: binding, scope, resolve and screen, dial, inject.
//! The response comes back with headers allowed and scrubbed, and a body that is decoded,
//! capped and scrubbed as it is read.

use std::sync::Arc;
use std::time::SystemTime;

use bma_types::Code;
use bytes::Bytes;
use http::header::{ACCEPT_ENCODING, CONTENT_ENCODING, LOCATION, USER_AGENT};
use http::{HeaderMap, HeaderValue, Method};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::binding::Binding;
use crate::body::Body;
use crate::client::Wire;
use crate::decode::Decoder;
use crate::dial::{Connect, Trust};
use crate::error::Refusal;
use crate::exchange::{Pooling, exchange};
pub use crate::fetched::Fetched;
use crate::fetched::SESSION_HEADER;
use crate::headers::{filter_request, filter_response};
use crate::inject::{Injection, Outgoing};
use crate::limits::Limits;
use crate::pool::{HttpPool, HttpScope};
use crate::profile::Profile;
use crate::proxy::ProxyHop;
use crate::redact::{Needles, Redactor};
use crate::redirect::{MAX_REDIRECTS, Next, next_hop};
use crate::resolve::Resolve;
use crate::scope::Scope;
use crate::scrub::{PreparedScrub, needles_of_call, scrub_refusal};
use crate::secret::SecretBytes;
use crate::taint::TaintFacts;
use crate::url::BoundUrl;
use crate::warning::Warning;

/// What the broker sends as `user-agent`.
pub const USER_AGENT_VALUE: &str = "buffmyagent-broker";

/// The broker's HTTP side: how it resolves, connects and trusts, and where it runs.
#[derive(Clone)]
pub struct Broker {
    /// Name resolution.
    pub resolver: Arc<dyn Resolve>,
    /// TCP connections to screened addresses.
    pub connect: Arc<dyn Connect>,
    /// TLS roots.
    pub trust: Trust,
    /// Which addresses a dial may reach.
    pub profile: Profile,
}

/// A credential: the secret and how it enters the request.
#[derive(Clone, Copy)]
pub struct Credential<'a> {
    /// From the sealed item.
    pub injection: &'a Injection,
    /// The value.
    pub secret: &'a SecretBytes,
}

/// One call.
pub struct Call<'a> {
    /// The method.
    pub method: Method,
    /// The URL, parsed once.
    pub url: BoundUrl,
    /// The caller's headers, before the deny list.
    pub headers: Vec<(String, String)>,
    /// The request body.
    pub body: Bytes,
    /// From the sealed item.
    pub binding: &'a Binding,
    /// From the connection.
    pub scope: &'a Scope,
    /// The credential, if the connection has one.
    pub credential: Option<Credential<'a>>,
    /// The request carries an approval proof: never re-sent to a new URL.
    pub approval: bool,
    /// A gate matched: a method other than `GET` or `HEAD` is never re-sent to a new URL.
    pub gate_matched: bool,
    /// Caps and timers.
    pub limits: Limits,
    /// `ExecRequest.session_tainted`.
    pub session_tainted: bool,
    /// Now, for signatures.
    pub time: SystemTime,
}

impl Broker {
    /// Runs `call` on connections of its own, one per hop. A refusal's cause and meta are
    /// scrubbed like the response.
    pub async fn fetch(&self, call: Call<'_>) -> Result<Fetched, Refusal> {
        self.run(None, call, None, None).await
    }

    /// [`Self::fetch`] with needles built once for the call's credential (else not used).
    pub async fn fetch_prepared(
        &self,
        call: Call<'_>,
        scrub: &PreparedScrub,
    ) -> Result<Fetched, Refusal> {
        self.run(None, call, None, Some(scrub)).await
    }

    /// Runs `call`, every hop through `proxy` when there is one (104/20), on connections of its
    /// own. The proxy's login is scrubbed like the target's credential.
    pub async fn fetch_via(
        &self,
        call: Call<'_>,
        proxy: Option<&ProxyHop<'_>>,
    ) -> Result<Fetched, Refusal> {
        self.run(None, call, proxy, None).await
    }

    /// Runs `call` on connections of `pool` keyed by `scope` (slice 19): a connection is reused
    /// only by a call with the same scope, host, port and pin. The credential is written into
    /// each request, never kept on a connection. With `proxy`, the scope's proxy part is the
    /// hop's [`ProxyHop::pool_key`], so a proxied connection is never shared with a direct call
    /// or another proxy, and a fallback to direct runs on the scope's direct connections.
    pub async fn fetch_pooled(
        &self,
        pool: &HttpPool,
        scope: &HttpScope,
        call: Call<'_>,
        proxy: Option<&ProxyHop<'_>>,
    ) -> Result<Fetched, Refusal> {
        self.run(Some((pool, scope)), call, proxy, None).await
    }

    async fn run(
        &self,
        pooling: Pooling<'_>,
        call: Call<'_>,
        proxy: Option<&ProxyHop<'_>>,
        prepared: Option<&PreparedScrub>,
    ) -> Result<Fetched, Refusal> {
        let (needles, mut warnings) = needles_of_call(call.credential, proxy, prepared).await?;
        let deadline = Instant::now() + call.limits.deadline;
        let run = self.hops(pooling, &call, proxy, &needles, &mut warnings, deadline);
        let outcome = match tokio::time::timeout_at(deadline, run).await {
            Ok(outcome) => outcome,
            Err(_) => Err(Refusal::from(Code::HostTimeout)),
        };
        outcome.map_err(|refusal| scrub_refusal(refusal, &needles))
    }

    async fn hops(
        &self,
        pooling: Pooling<'_>,
        call: &Call<'_>,
        proxy: Option<&ProxyHop<'_>>,
        needles: &Needles,
        warnings: &mut Vec<Warning>,
        deadline: Instant,
    ) -> Result<Fetched, Refusal> {
        if !crate::method::ALLOWED.contains(&call.method) {
            return Err(Code::HostMethodNotAllowed.into());
        }
        if call.body.len() as u64 > call.limits.request_body_bytes {
            return Err(Refusal::from(Code::HostResponseTooLarge).with_meta("side", "request"));
        }
        let reserved = call
            .credential
            .map(|c| c.injection.reserved_headers())
            .unwrap_or_default();
        let reserved: Vec<&str> = reserved.iter().map(String::as_str).collect();
        let (caller_headers, dropped) = filter_request(&call.headers, &reserved)?;
        warnings.extend(dropped);
        let pinned = call.approval
            || (call.gate_matched && call.method != Method::GET && call.method != Method::HEAD);
        let (mut url, mut method, mut body) =
            (call.url.clone(), call.method.clone(), call.body.clone());
        let (mut dialed_private, mut direct, mut fallback) = (false, false, false);
        for hop in 0..=MAX_REDIRECTS {
            if !call.binding.admits(&url) {
                let refusal = if hop == 0 {
                    Refusal::from(Code::HostNotBound)
                } else {
                    Refusal::from(Code::HostRedirectUnbound).with_cause(url.host().to_string())
                };
                return Err(refusal);
            }
            call.scope.check(&method, &url)?;
            // Inject from the secret itself, on every hop, after the binding admitted this URL.
            let mut outgoing = Outgoing {
                method: &method,
                url: &url,
                target: Zeroizing::new(url.path_and_query()),
                headers: base_headers(&caller_headers),
                body: &body,
                time: call.time,
            };
            if let Some(credential) = call.credential {
                credential
                    .injection
                    .apply(credential.secret, &mut outgoing)?;
            }
            let Outgoing {
                target, headers, ..
            } = outgoing;
            let wire = Wire {
                method: method.clone(),
                url: &url,
                target: &target,
                headers,
                body: body.clone(),
            };
            let (response, mut held, routed) =
                exchange(self, pooling, &url, call.binding, wire, proxy)
                    .await
                    .map_err(|refusal| after_hop(refusal, hop))?;
            dialed_private |= routed.private;
            (direct, fallback) = (direct | !routed.via_proxy, fallback | routed.fallback);
            let via_proxy = routed.via_proxy;
            tracing::debug!(host = %url.host(), port = url.port(), method = %method, hop, via_proxy, "dialed");
            let status = response.status().as_u16();
            tracing::debug!(host = %url.host(), status, "answered");
            let location = response
                .headers()
                .get(LOCATION)
                .and_then(|value| value.to_str().ok());
            match next_hop(status, location, &url, &method, &body, pinned)? {
                Next::Follow {
                    url: next,
                    method: next_method,
                    body: next_body,
                } => {
                    if hop == MAX_REDIRECTS {
                        return Err(Code::HostRedirectLimit.into());
                    }
                    (url, method, body) = (next, next_method, next_body);
                }
                Next::Stop => {
                    let (head, incoming) = response.into_parts();
                    let encoding = head
                        .headers
                        .get(CONTENT_ENCODING)
                        .and_then(|value| value.to_str().ok());
                    let decoder = Decoder::for_encoding(encoding)?;
                    let (headers, header_hits) = filter_response(&head.headers, needles);
                    let (final_url, url_hits) = needles.scrub_str(url.as_str());
                    let mut body = Body::new(
                        incoming,
                        decoder,
                        Redactor::new(needles.clone()),
                        call.limits.max_response_bytes,
                        call.limits.idle,
                        deadline,
                    );
                    body.hold(held.take());
                    let upstream_session = head
                        .headers
                        .get(SESSION_HEADER)
                        .and_then(|value| value.to_str().ok())
                        .map(|value| needles.scrub_str(value).0);
                    let facts = TaintFacts {
                        session_tainted: call.session_tainted,
                        credential: call.credential.is_some(),
                        bound: true,
                        redactions: header_hits + url_hits,
                        dialed_private,
                        via_proxy: proxy.is_some() && !direct,
                        proxy_fallback: fallback,
                    };
                    return Ok(Fetched {
                        status,
                        headers,
                        final_url,
                        body,
                        warnings: std::mem::take(warnings),
                        upstream_session,
                        facts,
                    });
                }
            }
        }
        Err(Code::HostRedirectLimit.into())
    }
}

fn base_headers(caller: &HeaderMap) -> HeaderMap {
    let mut headers = caller.clone();
    headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip, br"));
    headers.insert(USER_AGENT, HeaderValue::from_static(USER_AGENT_VALUE));
    headers
}

/// `meta.pool` says nothing was sent. After a redirect the first hop was, so a full pool on a
/// later hop keeps its code and retry time but not that claim.
fn after_hop(mut refusal: Refusal, hop: usize) -> Refusal {
    if hop > 0 {
        refusal.meta.retain(|(name, _)| *name != "pool");
    }
    refusal
}
