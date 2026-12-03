//! One dial: TCP, TLS through the caller's rustls config, the websocket upgrade with the bearer
//! token. No `Origin` header: the node refuses an upgrade that carries one.
//!
//! The control plane's origin is parsed here, once, in `for_origin` and `parse` (clippy
//! `disallowed-methods` is allowed on those two only, `tests/workspace_policy.rs` lists this
//! file). Upstream URLs that carry a credential are bma-broker's `BoundUrl`.

use std::sync::Arc;
use std::time::Duration;

use bma_types::Code;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use secrecy::{ExposeSecret, SecretString};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{HeaderValue, header};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{self, Error as WsError};
use url::{Host, Url};

use crate::backoff::Ended;
use crate::wire::MAX_FRAME_BYTES;

/// The path the control plane serves the helper socket on.
pub const LINK_PATH: &str = "/helpers/link";

/// The byte stream under the websocket: plain TCP (loopback only) or TLS.
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

pub type Socket = WebSocketStream<Box<dyn Io>>;

/// Where the helper dials, parsed once. `wss` to any host; `ws` only to a loopback address, for
/// tests and a control plane on the same machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkUrl {
    url: Url,
    tls: bool,
}

impl LinkUrl {
    /// The link on a control plane origin: `https://app.example.com` → `wss://app.example.com/helpers/link`.
    #[allow(clippy::disallowed_methods)]
    pub fn for_origin(origin: &str) -> Result<Self, Code> {
        let mut url = Url::parse(origin).map_err(|_| Code::HostUrlInvalid)?;
        let scheme = match url.scheme() {
            "https" => "wss",
            "http" => "ws",
            _ => return Err(Code::HostScheme),
        };
        url.set_scheme(scheme).map_err(|()| Code::HostScheme)?;
        url.set_path(LINK_PATH);
        Self::from_url(url)
    }

    /// A full `wss://` (or loopback `ws://`) URL.
    #[allow(clippy::disallowed_methods)]
    pub fn parse(text: &str) -> Result<Self, Code> {
        Self::from_url(Url::parse(text).map_err(|_| Code::HostUrlInvalid)?)
    }

    fn from_url(url: Url) -> Result<Self, Code> {
        if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
            return Err(Code::HostUrlInvalid);
        }
        let loopback = match url.host() {
            Some(Host::Domain(name)) => name == "localhost",
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            None => return Err(Code::HostUrlInvalid),
        };
        let tls = match url.scheme() {
            "wss" => true,
            "ws" if loopback => false,
            _ => return Err(Code::HostScheme),
        };
        Ok(Self { url, tls })
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.url.as_str()
    }
}

/// rustls with the bundled webpki roots and the aws-lc-rs provider: the workspace's one TLS
/// config. The daemon passes the broker's own config instead, so both trust the same roots.
pub fn default_tls() -> Result<Arc<ClientConfig>, Code> {
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| Code::HostTls)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// The websocket limits: nothing larger than the framework's frame cap is buffered.
fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(MAX_FRAME_BYTES))
        .max_frame_size(Some(MAX_FRAME_BYTES))
}

/// `Retry-After` in seconds. An HTTP date is not read: the backoff covers it.
fn retry_after(response: &tungstenite::http::Response<Option<Vec<u8>>>) -> Option<Duration> {
    let text = response.headers().get(header::RETRY_AFTER)?.to_str().ok()?;
    text.trim().parse::<u64>().ok().map(Duration::from_secs)
}

fn ended(error: &WsError) -> Ended {
    match error {
        WsError::Http(response) => Ended::Refused {
            status: response.status().as_u16(),
            retry_after: retry_after(response),
        },
        _ => Ended::Network,
    }
}

async fn stream(url: &LinkUrl, tls: Arc<ClientConfig>) -> Result<Box<dyn Io>, Ended> {
    let host = url.url.host().ok_or(Ended::Network)?;
    let port = url.url.port_or_known_default().ok_or(Ended::Network)?;
    let (tcp, name) = match host {
        Host::Domain(name) => (
            TcpStream::connect((name, port)).await,
            ServerName::try_from(name.to_owned()).map_err(|_| Ended::Network)?,
        ),
        Host::Ipv4(ip) => (TcpStream::connect((ip, port)).await, ServerName::from(ip)),
        Host::Ipv6(ip) => (TcpStream::connect((ip, port)).await, ServerName::from(ip)),
    };
    let tcp = tcp.map_err(|_| Ended::Network)?;
    tcp.set_nodelay(true).map_err(|_| Ended::Network)?;
    if !url.tls {
        return Ok(Box::new(tcp));
    }
    let tls = TlsConnector::from(tls)
        .connect(name, tcp)
        .await
        .map_err(|_| Ended::Network)?;
    Ok(Box::new(tls))
}

/// Dials once. Every failure is an [`Ended`] the schedule reads; none carries the token.
pub async fn dial(
    url: &LinkUrl,
    tls: Arc<ClientConfig>,
    token: &SecretString,
    timeout: Duration,
) -> Result<Socket, Ended> {
    let attempt = async {
        let mut request = url
            .as_str()
            .into_client_request()
            .map_err(|_| Ended::Network)?;
        let mut bearer = HeaderValue::from_str(&format!("Bearer {}", token.expose_secret()))
            .map_err(|_| Ended::Refused {
                status: 401,
                retry_after: None,
            })?;
        bearer.set_sensitive(true);
        request.headers_mut().insert(header::AUTHORIZATION, bearer);
        let io = stream(url, tls).await?;
        tokio_tungstenite::client_async_with_config(request, io, Some(ws_config()))
            .await
            .map(|(socket, _)| socket)
            .map_err(|error| ended(&error))
    };
    tokio::time::timeout(timeout, attempt)
        .await
        .map_err(|_| Ended::Network)?
}
