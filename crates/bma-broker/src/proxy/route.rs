//! One hop, direct or through the proxy: the target screen, the proxy screen, the tunnel, TLS to
//! the target, and the person's `fallback_direct`.

use std::net::IpAddr;
use std::sync::Arc;

use bma_types::Code;
use rustls::ClientConfig;
use tokio_rustls::TlsConnector;

use super::{ProxyHop, ProxyKind, connect, screen_target, socks5};
use crate::binding::Binding;
use crate::dial::{Connect, Dialed, Io, Trust, dial, first_answering, server_name};
use crate::error::Refusal;
use crate::fetch::Broker;
use crate::resolve::{Screened, screen};
use crate::url::BoundUrl;

/// How one hop was dialed.
pub(crate) struct Routed {
    pub dialed: Dialed,
    pub private: bool,
    pub via_proxy: bool,
    pub fallback: bool,
}

/// Dials `url` direct, or through `hop`: the target screen, the proxy screen, the tunnel, TLS to
/// the target. A proxy that cannot be reached or refuses sends the hop direct only with
/// `fallback_direct`, and then through the full direct path.
pub(crate) async fn route(
    broker: &Broker,
    url: &BoundUrl,
    binding: &Binding,
    hop: Option<&ProxyHop<'_>>,
) -> Result<Routed, Refusal> {
    let Some(hop) = hop else {
        return direct(broker, url, binding, false).await;
    };
    screen_target(url, binding, &broker.profile, broker.resolver.as_ref()).await?;
    let proxied = async {
        let screened = screen_proxy(broker, hop).await?;
        let dialed = dial(
            url,
            &screened.addrs,
            &broker.trust,
            broker.connect.as_ref(),
            Some(hop),
        )
        .await?;
        Ok::<_, Code>((dialed, screened.private))
    };
    match proxied.await {
        Ok((dialed, private)) => Ok(Routed {
            dialed,
            private,
            via_proxy: true,
            fallback: false,
        }),
        Err(Code::HostProxyUnreachable | Code::HostProxyRefused) if hop.fallback_direct => {
            tracing::debug!(proxy = %hop.id, "proxy failed, direct by the person's fallback");
            direct(broker, url, binding, true).await
        }
        Err(code) => {
            // The code only: the proxy's answer may echo the login, and is never kept.
            tracing::debug!(proxy = %hop.id, %code, "proxy hop refused");
            Err(Refusal::from(code).with_meta("hop", "proxy"))
        }
    }
}

/// The proxy's own address, resolved and screened by profile like a target. A lookup that fails
/// or is slow is the proxy being unreachable; an address the profile refuses keeps its code.
pub(crate) async fn screen_proxy(broker: &Broker, hop: &ProxyHop<'_>) -> Result<Screened, Code> {
    screen(
        &hop.endpoint,
        &hop.binding,
        &broker.profile,
        broker.resolver.as_ref(),
    )
    .await
    .map_err(|code| match code {
        Code::HostDns | Code::HostTimeout => Code::HostProxyUnreachable,
        other => other,
    })
}

async fn direct(
    broker: &Broker,
    url: &BoundUrl,
    binding: &Binding,
    fallback: bool,
) -> Result<Routed, Refusal> {
    let screened = screen(url, binding, &broker.profile, broker.resolver.as_ref()).await?;
    let dialed = dial(
        url,
        &screened.addrs,
        &broker.trust,
        broker.connect.as_ref(),
        None,
    )
    .await?;
    Ok(Routed {
        dialed,
        private: screened.private,
        via_proxy: false,
        fallback,
    })
}

/// TCP to the screened proxy, TLS to it when asked, then the handshake. The stream it returns
/// carries the target's TLS.
pub(crate) async fn tunnel(
    hop: &ProxyHop<'_>,
    target: &BoundUrl,
    addrs: &[IpAddr],
    trust: &Trust,
    connect: &dyn Connect,
) -> Result<Box<dyn Io>, Code> {
    let tcp = first_answering(addrs, hop.endpoint.port(), connect)
        .await
        .map_err(|_| Code::HostProxyUnreachable)?;
    if !hop.tls {
        // `new` refuses a login without TLS; this is the second lock on the same door.
        if hop.login.is_some() {
            return Err(Code::HostScheme);
        }
        return Ok(Box::new(handshake(hop, tcp, target).await?));
    }
    let config: Arc<ClientConfig> = trust.without_alpn();
    let tls = TlsConnector::from(config)
        .connect(server_name(&hop.endpoint)?, tcp)
        .await
        .map_err(|_| Code::HostTls)?;
    Ok(Box::new(handshake(hop, tls, target).await?))
}

async fn handshake<S: Io>(hop: &ProxyHop<'_>, stream: S, target: &BoundUrl) -> Result<S, Code> {
    match hop.kind {
        ProxyKind::HttpConnect => connect::open(stream, target, hop.login()).await,
        ProxyKind::Socks5 => socks5::open(stream, target, hop.login()).await,
    }
}
