//! The native [`Transport`]: one hop's exchange on a pooled connection (slice 19) or on one of
//! its own, direct or through the connection's proxy (slice 20). The shared hop loop's checks
//! have all run before it.

use http::header::{ACCEPT_ENCODING, USER_AGENT};
use http::{HeaderMap, HeaderValue, Response};
use hyper::body::Incoming;

use crate::binding::Binding;
use crate::client::{Wire, handshake};
use crate::error::Refusal;
use crate::fetch::Broker;
use crate::pool::{Held, HttpPool, HttpScope};
use crate::proxy::{ProxyHop, route};
use crate::transport::{Answer, Hop, Transport, USER_AGENT_VALUE};
use crate::url::BoundUrl;

/// A pool and the scope a call may share its connections in.
pub(crate) type Pooling<'p> = Option<(&'p HttpPool, &'p HttpScope)>;

/// How one hop was routed.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct HopFacts {
    /// The dial used a private or loopback address (the target's, or the proxy's).
    pub private: bool,
    /// The hop went through the proxy.
    pub via_proxy: bool,
    /// The proxy failed and the person's `fallback_direct` sent the hop direct.
    pub fallback: bool,
}

/// How a whole call was routed, over its hops.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Routed {
    /// A hop dialed a private or loopback address.
    pub private: bool,
    /// A hop went direct.
    pub direct: bool,
    /// A hop fell back to direct.
    pub fallback: bool,
}

/// The native transport of one call: the broker's resolver, dialer and trust, its pool, the
/// call's binding (for the dial's screen) and its proxy.
pub(crate) struct Native<'c, 'p> {
    broker: &'c Broker,
    pooling: Pooling<'c>,
    binding: &'c Binding,
    proxy: Option<&'c ProxyHop<'p>>,
    routed: Routed,
}

impl<'c, 'p> Native<'c, 'p> {
    pub(crate) fn new(
        broker: &'c Broker,
        pooling: Pooling<'c>,
        binding: &'c Binding,
        proxy: Option<&'c ProxyHop<'p>>,
    ) -> Self {
        Self {
            broker,
            pooling,
            binding,
            proxy,
            routed: Routed::default(),
        }
    }

    /// How the call's hops were routed.
    pub(crate) fn routed(&self) -> Routed {
        self.routed
    }
}

impl Transport for Native<'_, '_> {
    type Stream = (Incoming, Option<Held>);

    fn defaults(&self, headers: &mut HeaderMap) {
        headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip, br"));
        headers.insert(USER_AGENT, HeaderValue::from_static(USER_AGENT_VALUE));
    }

    async fn send(&mut self, hop: Hop<'_>) -> Result<Answer<Self::Stream>, Refusal> {
        let wire = Wire {
            method: hop.method.clone(),
            url: hop.url,
            target: hop.target,
            headers: hop.headers,
            body: hop.body,
        };
        let (response, held, facts) = exchange(
            self.broker,
            self.pooling,
            hop.url,
            self.binding,
            wire,
            self.proxy,
        )
        .await
        .map_err(|refusal| after_hop(refusal, hop.index))?;
        self.routed.private |= facts.private;
        self.routed.direct |= !facts.via_proxy;
        self.routed.fallback |= facts.fallback;
        let via_proxy = facts.via_proxy;
        tracing::debug!(host = %hop.url.host(), port = hop.url.port(), method = %hop.method, hop = hop.index, via_proxy, "dialed");
        let (head, incoming) = response.into_parts();
        Ok(Answer {
            status: head.status.as_u16(),
            headers: head.headers,
            body: (incoming, held),
        })
    }
}

/// `meta.pool` says nothing was sent. After a redirect the first hop was, so a full pool on a
/// later hop keeps its code and retry time but not that claim.
fn after_hop(mut refusal: Refusal, hop: usize) -> Refusal {
    if hop > 0 {
        refusal.meta.retain(|(name, _)| *name != "pool");
    }
    refusal
}

/// Sends `wire` on a pooled connection, or on one dialed here; through `proxy` when there is
/// one. Answers the response, the pooled connection it holds, and how it was routed.
pub(crate) async fn exchange(
    broker: &Broker,
    pooling: Pooling<'_>,
    url: &BoundUrl,
    binding: &Binding,
    wire: Wire<'_>,
    proxy: Option<&ProxyHop<'_>>,
) -> Result<(Response<Incoming>, Option<Held>, HopFacts), Refusal> {
    if let Some((pool, scope)) = pooling {
        let (response, held, facts) = pool
            .exchange(broker, scope, url, binding, wire, proxy)
            .await?;
        return Ok((response, Some(held), facts));
    }
    let routed = route(broker, url, binding, proxy).await?;
    let facts = HopFacts {
        private: routed.private,
        via_proxy: routed.via_proxy,
        fallback: routed.fallback,
    };
    let mut sender = handshake(routed.dialed).await?;
    crate::sent::mark();
    let response = sender.send(wire).await?;
    crate::sent::answered(response.status().as_u16());
    Ok((response, None, facts))
}
