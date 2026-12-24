//! [`Broker::fetch`]: one credentialed HTTP call, end to end, on the native transport. The hop
//! loop and its checks are [`drive`]'s, shared with the browser build: binding, scope and
//! injection on every hop, before a byte is sent. Here: the native transport (resolve and
//! screen, dial, pools, proxy), the call's deadline, and a body that is decoded, capped and
//! scrubbed as it is read.

use std::sync::Arc;

use bma_types::Code;
use tokio::time::Instant;

use crate::body::Body;
use crate::call::Call;
use crate::decode::Decoder;
use crate::dial::{Connect, Trust};
use crate::error::Refusal;
use crate::exchange::{Native, Pooling};
pub use crate::fetched::Fetched;
use crate::pool::{HttpPool, HttpScope};
use crate::profile::Profile;
use crate::proxy::ProxyHop;
use crate::redact::Redactor;
use crate::resolve::Resolve;
use crate::scrub::{PreparedScrub, needles_of_call};
use crate::taint::TaintFacts;
use crate::transport::{Head, drive, scrub_refusal};

/// The broker's HTTP side: how it resolves, connects and trusts, and where it runs.
#[derive(Clone)]
pub struct Broker {
    /// Name resolution.
    pub resolver: Arc<dyn Resolve>,
    /// TCP connections to screened addresses.
    pub connect: Arc<dyn Connect>,
    /// TLS roots.
    pub trust: Trust,
    /// Which addresses a dial may reach, and which capability set applies.
    pub profile: Profile,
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
        let (needles, mut warnings) =
            needles_of_call((call.credential, call.plan), proxy, prepared).await?;
        let set = self.profile.capabilities();
        let limits = set.clamp(call.limits);
        let deadline = Instant::now() + limits.deadline;
        let mut native = Native::new(self, pooling, call.binding, proxy);
        let run = drive(&mut native, set, &call, &mut warnings);
        let landed = match tokio::time::timeout_at(deadline, run).await {
            Ok(Ok(landed)) => landed,
            Ok(Err(refusal)) => return Err(scrub_refusal(refusal, &needles)),
            Err(_) => return Err(Refusal::from(Code::HostTimeout)),
        };
        let head = Head::of(&landed.answer.headers, &landed.url, &needles);
        let decoder = Decoder::for_encoding(head.encoding.as_deref())
            .map_err(|code| scrub_refusal(code.into(), &needles))?;
        let (incoming, held) = landed.answer.body;
        let mut body = Body::new(
            incoming,
            decoder,
            Redactor::new(needles),
            limits.max_response_bytes,
            limits.idle,
            deadline,
        );
        body.hold(held);
        let routed = native.routed();
        let facts = TaintFacts {
            session_tainted: call.session_tainted,
            credential: call.credential.is_some() || call.plan.is_some(),
            bound: true,
            redactions: head.redactions,
            dialed_private: routed.private,
            via_proxy: proxy.is_some() && !routed.direct,
            proxy_fallback: routed.fallback,
        };
        Ok(Fetched {
            status: landed.answer.status,
            headers: head.headers,
            final_url: head.final_url,
            body,
            warnings,
            upstream_session: head.upstream_session,
            facts,
        })
    }
}
