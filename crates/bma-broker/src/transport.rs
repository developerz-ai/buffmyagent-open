//! [`Transport`]: how one admitted hop reaches the network (104/23). Two implementations: the
//! native dialer of slice 04 (resolve, screen, pin, dial, pools, proxy; `exchange.rs`), and the
//! browser's `fetch` in the WebAssembly core (`bma-core-wasm`).
//!
//! Everything a transport must not be trusted to repeat runs once, here, above it: the method,
//! the request body cap, the caller's header rules, the binding and the scope of every hop, the
//! capability set's header and redirect rules, the injection from the secret itself, and the
//! response's allowed and scrubbed headers. The body's caps and redactor are [`Pipe`]'s. A
//! transport gets a hop that passed all of it and answers a status, headers and a body stream.
//!
//! [`Pipe`]: crate::Pipe

use bma_types::Code;
use bytes::Bytes;
use http::header::{CONTENT_ENCODING, LOCATION};
use http::{HeaderMap, Method};
use zeroize::Zeroizing;

use crate::call::Call;
use crate::capability::CapabilitySet;
use crate::error::Refusal;
use crate::headers::{filter_request, filter_response};
use crate::inject::Outgoing;
use crate::need::Need;
use crate::redact::Needles;
use crate::redirect::{MAX_REDIRECTS, Next, next_hop};
use crate::url::BoundUrl;
use crate::warning::Warning;

/// The response header an upstream MCP server names its session with. Never returned to a
/// caller; kept apart in [`Head::upstream_session`] for the executor's session pool.
pub const SESSION_HEADER: &str = "mcp-session-id";

/// What the native broker sends as `user-agent`.
pub const USER_AGENT_VALUE: &str = "buffmyagent-broker";

/// One hop, after every shared check: what a transport sends, byte for byte.
pub struct Hop<'a> {
    /// 0 for the first request, then one per redirect followed.
    pub index: usize,
    /// The method.
    pub method: &'a Method,
    /// The URL the binding and scope admitted. Its serialization is the only URL sent.
    pub url: &'a BoundUrl,
    /// The request target, path and query, after a `query` injection.
    pub target: &'a str,
    /// Every header to send, the injected ones included. Never `host`.
    pub headers: HeaderMap,
    /// The body.
    pub body: Bytes,
}

/// A transport's answer to one hop: the head, and the body as the transport streams it.
pub struct Answer<S> {
    /// The status code.
    pub status: u16,
    /// The response headers, unfiltered: [`Head::of`] filters and scrubs them.
    pub headers: HeaderMap,
    /// The body stream, read through a [`Pipe`](crate::Pipe).
    pub body: S,
}

/// Where admitted hops go. See the module comment.
pub trait Transport {
    /// The body stream of an answer.
    type Stream;

    /// Headers this transport writes on every hop before the injection runs. The native
    /// transport asks for `gzip, br` and names the broker; `fetch` writes none (the browser
    /// sets and decodes them itself).
    fn defaults(&self, headers: &mut HeaderMap);

    /// Sends `hop`. A refusal is the transport's own: unreachable, timed out, a redirect the
    /// browser would not show.
    fn send(&mut self, hop: Hop<'_>)
    -> impl Future<Output = Result<Answer<Self::Stream>, Refusal>>;
}

/// The answer of the last hop, and its URL.
pub struct Landed<S> {
    /// The answer.
    pub answer: Answer<S>,
    /// The URL that answered, without what the injection wrote into it.
    pub url: BoundUrl,
    /// A redirect led to it: the URL is a server's text, not the caller's.
    pub redirected: bool,
}

/// Runs `call` through `transport` under `set`: every hop admitted by the binding and the scope,
/// injected from the secret, and a redirect followed only when `set` re-checks redirects (else
/// refused, `X_HOST_REDIRECT_UNBOUND`). `warnings` gets the headers dropped from the caller's.
///
/// # Errors
///
/// The first refusal, unscrubbed: the caller scrubs it with the call's needles.
pub async fn drive<T: Transport>(
    transport: &mut T,
    set: &CapabilitySet,
    call: &Call<'_>,
    warnings: &mut Vec<Warning>,
) -> Result<Landed<T::Stream>, Refusal> {
    if !crate::method::ALLOWED.contains(&call.method) {
        return Err(Code::HostMethodNotAllowed.into());
    }
    call.limits.check_request_body(call.body.len())?;
    // One credential or one plan, never both: two writers on a request is a sealed item misread.
    if call.credential.is_some() && call.plan.is_some() {
        return Err(Code::SecretFormatUnsupported.into());
    }
    let reserved = call
        .credential
        .map(|c| c.injection.reserved_headers())
        .unwrap_or_default();
    let mut reserved: Vec<&str> = reserved.iter().map(String::as_str).collect();
    reserved.extend(call.plan.iter().flat_map(|plan| plan.reserved_headers()));
    let (caller_headers, dropped) = filter_request(&call.headers, &reserved)?;
    warnings.extend(dropped);
    let mut needs: Vec<Need<'_>> = caller_headers
        .keys()
        .map(|n| Need::Header(n.as_str()))
        .collect();
    needs.extend(reserved.iter().map(|name| Need::Header(name)));
    set.check(&needs)?;
    let pinned = call.approval
        || (call.gate_matched && call.method != Method::GET && call.method != Method::HEAD)
        || call.plan.is_some_and(|plan| plan.is_pinned());
    let (mut url, mut method, mut body) =
        (call.url.clone(), call.method.clone(), call.body.clone());
    for index in 0..=MAX_REDIRECTS {
        if !call.binding.admits(&url) {
            return Err(if index == 0 {
                Refusal::from(Code::HostNotBound)
            } else {
                Refusal::from(Code::HostRedirectUnbound).with_cause(url.host().to_string())
            });
        }
        call.scope.check(&method, &url)?;
        // Inject from the secret itself, on every hop, after the binding admitted this URL.
        let mut headers = caller_headers.clone();
        if url.authority() != call.url.authority() {
            // A session is known to the server that named it, not to the one it redirects to.
            headers.remove(SESSION_HEADER);
        }
        transport.defaults(&mut headers);
        let mut outgoing = Outgoing {
            method: &method,
            url: &url,
            target: Zeroizing::new(url.path_and_query()),
            headers,
            body: &body,
            time: call.time,
        };
        if let Some(credential) = call.credential {
            credential
                .injection
                .apply(credential.secret, &mut outgoing)?;
        }
        let Outgoing {
            mut target,
            mut headers,
            ..
        } = outgoing;
        let mut sent = body.clone();
        if let Some(plan) = call.plan {
            // The rules, from the sealed fields themselves, after the binding admitted this URL.
            let planned = plan.hop(&method, &url, &headers, &body, call.time)?;
            (target, headers, sent) = (planned.target, planned.headers, planned.body);
        }
        let hop = Hop {
            index,
            method: &method,
            url: &url,
            target: &target,
            headers,
            body: sent,
        };
        let answer = transport.send(hop).await?;
        tracing::debug!(host = %url.host(), status = answer.status, index, "answered");
        let location = answer
            .headers
            .get(LOCATION)
            .and_then(|value| value.to_str().ok());
        let redirect = location.is_some() && matches!(answer.status, 301 | 302 | 303 | 307 | 308);
        if redirect && !set.redirect_recheck {
            let cause = location.and_then(|to| url.join(to).ok());
            let refusal = Refusal::from(Code::HostRedirectUnbound);
            return Err(match cause {
                Some(to) => refusal.with_cause(to.host().to_string()),
                None => refusal,
            });
        }
        match next_hop(answer.status, location, &url, &method, &body, pinned)? {
            Next::Follow {
                url: next,
                method: next_method,
                body: next_body,
            } => {
                if index == MAX_REDIRECTS {
                    return Err(Code::HostRedirectLimit.into());
                }
                (url, method, body) = (next, next_method, next_body);
            }
            Next::Stop => {
                return Ok(Landed {
                    answer,
                    url,
                    redirected: index > 0,
                });
            }
        }
    }
    Err(Code::HostRedirectLimit.into())
}

/// A response head as the caller may read it.
pub struct Head {
    /// Allowed headers, scrubbed.
    pub headers: Vec<(String, String)>,
    /// The URL that answered, without what the injection wrote into it. Scrubbed when a
    /// redirect led there; else it is the caller's own, answered as given and compared with
    /// nothing.
    pub final_url: String,
    /// The upstream's `mcp-session-id`, scrubbed.
    pub upstream_session: Option<String>,
    /// `content-encoding`, for a transport whose body arrives encoded.
    pub encoding: Option<String>,
    /// Replacements in headers and URL.
    pub redactions: u64,
}

impl Head {
    /// The caller's view of `landed`, scrubbed with `needles`.
    #[must_use]
    pub fn of<S>(landed: &Landed<S>, needles: &Needles) -> Self {
        let headers = &landed.answer.headers;
        let (allowed, header_hits) = filter_response(headers, needles);
        let (final_url, url_hits) = if landed.redirected {
            needles.scrub_str(landed.url.as_str())
        } else {
            (landed.url.as_str().to_owned(), 0)
        };
        let text = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
        Self {
            headers: allowed,
            final_url,
            upstream_session: text(SESSION_HEADER).map(|value| needles.scrub_str(value).0),
            encoding: text(CONTENT_ENCODING.as_str()).map(str::to_owned),
            redactions: header_hits + url_hits,
        }
    }
}

/// `refusal` with its cause and meta scrubbed by `needles`. `meta.header` stays as it is: it is
/// the caller's own header name.
#[must_use]
pub fn scrub_refusal(mut refusal: Refusal, needles: &Needles) -> Refusal {
    refusal.cause = refusal.cause.map(|cause| needles.scrub_str(&cause).0);
    for (_, value) in refusal
        .meta
        .iter_mut()
        .filter(|(name, _)| *name != "header")
    {
        *value = needles.scrub_str(value).0;
    }
    refusal
}
