//! One hop's exchange: on a pooled connection (slice 19) or on one of its own, direct or through
//! the connection's proxy (slice 20). The fetch loop's checks have all run before it.

use http::Response;
use hyper::body::Incoming;

use crate::binding::Binding;
use crate::client::{Wire, handshake};
use crate::error::Refusal;
use crate::fetch::Broker;
use crate::pool::{Held, HttpPool, HttpScope};
use crate::proxy::{ProxyHop, route};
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
    Ok((response, None, facts))
}
