//! The dial: TCP to a screened address, then TLS with the server name from the [`BoundUrl`].
//! No proxy is ever read from the environment: the broker connects to the address it screened,
//! or through the connection's own [`ProxyHop`] (104/20), whose address it screened instead.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bma_types::Code;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpSocket, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::proxy::{ProxyHop, tunnel};
use crate::url::{BoundUrl, Host};

/// How long TCP and the TLS handshake may take together.
pub const CONNECT_DEADLINE: Duration = Duration::from_secs(10);

/// The longest one address may take to accept TCP before the next one is tried. With many
/// addresses each gets its share of [`CONNECT_DEADLINE`] instead.
pub const ADDRESS_DEADLINE: Duration = Duration::from_secs(3);

/// The part of [`CONNECT_DEADLINE`] kept for the TLS handshake.
pub const TLS_RESERVE: Duration = Duration::from_secs(3);
/// The least time an address gets, however many there are.
pub const MIN_ADDRESS_SHARE: Duration = Duration::from_millis(250);
/// How long the proxy hop (TCP, TLS to the proxy, the handshake) may take: past it the proxy is
/// unreachable, and the target's TLS keeps [`TLS_RESERVE`].
pub const PROXY_DEADLINE: Duration = CONNECT_DEADLINE.saturating_sub(TLS_RESERVE);

/// A byte stream the target's TLS runs over: TCP, or a proxy tunnel.
pub(crate) trait Io: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// The future a [`Connect`] returns.
pub type Connecting = Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send>>;

/// Opens a TCP connection to an address that was already screened. A seam: tests route every
/// address to a local server and count what arrives.
pub trait Connect: Send + Sync {
    /// Connects to `addr`. Never resolves a name and never goes through a proxy.
    fn connect(&self, addr: SocketAddr) -> Connecting;

    /// Connects to `addr` from the local address `source` (slice 22: the org's pinned egress
    /// address). A test network keeps routing through [`Connect::connect`] unless it records the
    /// source itself; [`Direct`] binds it, and a bind that fails fails the dial: never another
    /// address.
    fn connect_from(&self, addr: SocketAddr, source: IpAddr) -> Connecting {
        let _ = source;
        self.connect(addr)
    }
}

/// The production [`Connect`]: a plain TCP connection to the address.
pub struct Direct;

impl Connect for Direct {
    fn connect(&self, addr: SocketAddr) -> Connecting {
        Box::pin(TcpStream::connect(addr))
    }

    fn connect_from(&self, addr: SocketAddr, source: IpAddr) -> Connecting {
        Box::pin(async move {
            let socket = match addr {
                SocketAddr::V4(_) => TcpSocket::new_v4()?,
                SocketAddr::V6(_) => TcpSocket::new_v6()?,
            };
            socket.bind(SocketAddr::new(source, 0))?;
            socket.connect(addr).await
        })
    }
}

/// The certificates a TLS server must chain to. Production uses the bundled webpki roots, the
/// same on every system; never the system store.
#[derive(Clone)]
pub struct Trust {
    config: Arc<ClientConfig>,
}

impl Trust {
    /// The bundled webpki roots.
    pub fn bundled() -> Result<Self, Code> {
        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        Self::with_roots(roots)
    }

    /// Other roots: a test's own certificate authority.
    pub fn with_roots(roots: RootCertStore) -> Result<Self, Code> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| Code::HostTls)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Self {
            config: Arc::new(config),
        })
    }

    /// The same roots with no ALPN: for TLS to a proxy, which speaks no HTTP/2 tunnel.
    pub(crate) fn without_alpn(&self) -> Arc<ClientConfig> {
        let mut config = (*self.config).clone();
        config.alpn_protocols.clear();
        Arc::new(config)
    }
}

/// A TLS connection, and whether the server chose HTTP/2.
pub struct Dialed {
    /// The stream.
    pub stream: TlsStream<Box<dyn Io>>,
    /// ALPN chose `h2`.
    pub http2: bool,
}

/// Connects to the first of `addrs` that answers, then runs TLS with the server name taken
/// from `url`. [`Code::HostUnreachable`] when no address answers, [`Code::HostTls`] when the
/// handshake or the certificate fails, [`Code::HostTimeout`] past [`CONNECT_DEADLINE`].
///
/// With `proxy`, `addrs` are the proxy's screened addresses: the target's TLS runs inside the
/// tunnel, with the target's name and the same roots. A proxy that cannot be reached within
/// [`PROXY_DEADLINE`] is [`Code::HostProxyUnreachable`]; one that refuses
/// [`Code::HostProxyRefused`].
pub async fn dial(
    url: &BoundUrl,
    addrs: &[IpAddr],
    trust: &Trust,
    connect: &dyn Connect,
    proxy: Option<&ProxyHop<'_>>,
) -> Result<Dialed, Code> {
    let attempt = async {
        let stream: Box<dyn Io> = match proxy {
            None => Box::new(first_answering(addrs, url.port(), connect).await?),
            Some(hop) => {
                tokio::time::timeout(PROXY_DEADLINE, tunnel(hop, url, addrs, trust, connect))
                    .await
                    .map_err(|_| Code::HostProxyUnreachable)??
            }
        };
        let stream = TlsConnector::from(trust.config.clone())
            .connect(server_name(url)?, stream)
            .await
            .map_err(|_| Code::HostTls)?;
        let http2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
        Ok(Dialed { stream, http2 })
    };
    tokio::time::timeout(CONNECT_DEADLINE, attempt)
        .await
        .map_err(|_| Code::HostTimeout)?
}

/// The TLS server name of `url`: its DNS name or its IP literal.
pub(crate) fn server_name(url: &BoundUrl) -> Result<ServerName<'static>, Code> {
    match url.host() {
        Host::Name(name) => ServerName::try_from(name.clone()).map_err(|_| Code::HostTls),
        Host::Ip(ip) => Ok(ServerName::IpAddress((*ip).into())),
    }
}

pub(crate) async fn first_answering(
    addrs: &[IpAddr],
    port: u16,
    connect: &dyn Connect,
) -> Result<TcpStream, Code> {
    // Every address gets its turn inside the dial's deadline, at most ADDRESS_DEADLINE each.
    // TLS keeps TLS_RESERVE of the dial's deadline.
    let count = u32::try_from(addrs.len().max(1)).unwrap_or(u32::MAX);
    let budget = ADDRESS_DEADLINE
        .min(CONNECT_DEADLINE.saturating_sub(TLS_RESERVE) / count)
        .max(MIN_ADDRESS_SHARE);
    for addr in addrs {
        let attempt = tokio::time::timeout(budget, connect.connect(SocketAddr::new(*addr, port)));
        if let Ok(Ok(tcp)) = attempt.await {
            // Small writes (headers, then a body) go out at once.
            tcp.set_nodelay(true).map_err(|_| Code::HostUnreachable)?;
            return Ok(tcp);
        }
    }
    Err(Code::HostUnreachable)
}
