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
use crate::client::{Wire, handshake};
use crate::decode::Decoder;
use crate::dial::{Connect, Trust, dial};
use crate::error::Refusal;
pub use crate::fetched::Fetched;
use crate::fetched::SESSION_HEADER;
use crate::headers::{filter_request, filter_response};
use crate::inject::{Injection, Outgoing};
use crate::limits::Limits;
use crate::pool::{Held, HttpPool, HttpScope};
use crate::profile::Profile;
use crate::redact::{Needles, Redactor};
use crate::redirect::{MAX_REDIRECTS, Next, next_hop};
use crate::resolve::{Resolve, screen};
use crate::scope::Scope;
use crate::secret::SecretBytes;
use crate::taint::TaintFacts;
use crate::url::BoundUrl;
use crate::warning::Warning;

/// A pool and the scope a call may share its connections in.
type Pooling<'p> = Option<(&'p HttpPool, &'p HttpScope)>;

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
        self.run(None, call).await
    }

    /// Runs `call` on connections of `pool` keyed by `scope` (slice 19): a connection is reused
    /// only by a call with the same scope, host, port and pin. The credential is written into
    /// each request, never kept on a connection.
    pub async fn fetch_pooled(
        &self,
        pool: &HttpPool,
        scope: &HttpScope,
        call: Call<'_>,
    ) -> Result<Fetched, Refusal> {
        self.run(Some((pool, scope)), call).await
    }

    async fn run(&self, pooling: Pooling<'_>, call: Call<'_>) -> Result<Fetched, Refusal> {
        let (needles, mut warnings) = needles_for(call.credential)?;
        let deadline = Instant::now() + call.limits.deadline;
        let run = self.hops(pooling, &call, &needles, &mut warnings, deadline);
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
        let mut dialed_private = false;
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
            let (response, mut held, private) =
                self.exchange(pooling, &url, call.binding, wire).await?;
            dialed_private |= private;
            tracing::debug!(host = %url.host(), port = url.port(), method = %method, hop, "dialed");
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

impl Broker {
    /// One hop: on a pooled connection, or on one of its own screened and dialed here.
    async fn exchange(
        &self,
        pooling: Pooling<'_>,
        url: &BoundUrl,
        binding: &Binding,
        wire: Wire<'_>,
    ) -> Result<(http::Response<hyper::body::Incoming>, Option<Held>, bool), Refusal> {
        if let Some((pool, scope)) = pooling {
            let (response, held, private) = pool.exchange(self, scope, url, binding, wire).await?;
            return Ok((response, Some(held), private));
        }
        let screened = screen(url, binding, &self.profile, self.resolver.as_ref()).await?;
        let dialed = dial(url, &screened.addrs, &self.trust, self.connect.as_ref()).await?;
        let response = handshake(dialed).await?.send(wire).await?;
        Ok((response, None, screened.private))
    }
}

fn needles_for(credential: Option<Credential<'_>>) -> Result<(Needles, Vec<Warning>), Refusal> {
    let Some(credential) = credential else {
        return Ok((Needles::none(), Vec::new()));
    };
    let derived = credential.injection.derived_forms(credential.secret)?;
    let extra: Vec<&[u8]> = derived.iter().map(|form| form.as_slice()).collect();
    Ok(Needles::build(&[credential.secret], &extra)?)
}

fn base_headers(caller: &HeaderMap) -> HeaderMap {
    let mut headers = caller.clone();
    headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip, br"));
    headers.insert(USER_AGENT, HeaderValue::from_static(USER_AGENT_VALUE));
    headers
}

fn scrub_refusal(mut refusal: Refusal, needles: &Needles) -> Refusal {
    refusal.cause = refusal.cause.map(|cause| needles.scrub_str(&cause).0);
    for (_, value) in &mut refusal.meta {
        *value = needles.scrub_str(value).0;
    }
    refusal
}
