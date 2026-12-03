//! Sends requests on a dialed connection: HTTP/1.1 or HTTP/2, as ALPN chose. No HTTP/3, no
//! `Upgrade`, no `CONNECT`. A [`Sender`] outlives one request, so a pooled connection carries the
//! next one (slice 19); the credential is written into each request, never into the connection.

use std::time::Duration;

use bma_types::Code;
use bytes::Bytes;
use http::header::HOST;
use http::{HeaderMap, HeaderValue, Method, Request, Response, Uri};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};

use crate::dial::Dialed;
use crate::url::BoundUrl;

/// How long a pooled connection may take to be ready for its next request.
pub(crate) const READY_WAIT: Duration = Duration::from_secs(1);

/// What goes on the wire for one hop. Every byte of the target comes from a [`BoundUrl`].
pub(crate) struct Wire<'a> {
    pub method: Method,
    pub url: &'a BoundUrl,
    pub target: &'a str,
    pub headers: HeaderMap,
    pub body: Bytes,
}

/// A connection's request side, after the handshake.
pub(crate) enum Sender {
    /// HTTP/1.1.
    H1(http1::SendRequest<Full<Bytes>>),
    /// HTTP/2.
    H2(http2::SendRequest<Full<Bytes>>),
}

impl crate::pool::Pooled for Sender {
    fn is_open(&self) -> bool {
        match self {
            Self::H1(sender) => !sender.is_closed(),
            Self::H2(sender) => !sender.is_closed(),
        }
    }
}

/// The HTTP handshake on a dialed connection. The connection's task runs until its last
/// sender and response are dropped.
pub(crate) async fn handshake(dialed: Dialed) -> Result<Sender, Code> {
    let io = TokioIo::new(dialed.stream);
    if dialed.http2 {
        let (sender, connection) = http2::handshake(TokioExecutor::new(), io)
            .await
            .map_err(|_| Code::HostUnreachable)?;
        tokio::spawn(async move {
            let _closed = connection.await;
        });
        Ok(Sender::H2(sender))
    } else {
        let (sender, connection) = http1::handshake(io)
            .await
            .map_err(|_| Code::HostUnreachable)?;
        tokio::spawn(async move {
            let _closed = connection.await;
        });
        Ok(Sender::H1(sender))
    }
}

impl Sender {
    /// True once the connection can take a request, within [`READY_WAIT`]. A reused HTTP/1.1
    /// connection whose last response was not read to its end never becomes ready.
    pub(crate) async fn ready(&mut self) -> bool {
        let ready = async {
            match self {
                Self::H1(sender) => sender.ready().await.is_ok(),
                Self::H2(sender) => sender.ready().await.is_ok(),
            }
        };
        tokio::time::timeout(READY_WAIT, ready)
            .await
            .unwrap_or(false)
    }

    /// Sends `wire` and returns the response head with its streaming body.
    pub(crate) async fn send(&mut self, wire: Wire<'_>) -> Result<Response<Incoming>, Code> {
        let http2 = matches!(self, Self::H2(_));
        let authority = wire.url.authority();
        let (uri, host) = if http2 {
            (format!("https://{authority}{}", wire.target), None)
        } else {
            (wire.target.to_owned(), Some(authority))
        };
        let uri = Uri::try_from(uri).map_err(|_| Code::HostUrlInvalid)?;
        let mut request = Request::builder()
            .method(wire.method)
            .uri(uri)
            .body(Full::new(wire.body))
            .map_err(|_| Code::HostUrlInvalid)?;
        *request.headers_mut() = wire.headers;
        if let Some(host) = host {
            let host = HeaderValue::from_str(&host).map_err(|_| Code::HostUrlInvalid)?;
            request.headers_mut().insert(HOST, host);
        }
        let sent = match self {
            Self::H1(sender) => sender.send_request(request).await,
            Self::H2(sender) => sender.send_request(request).await,
        };
        sent.map_err(|_| Code::HostUnreachable)
    }
}
