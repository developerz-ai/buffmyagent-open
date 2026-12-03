//! Sends one request on a dialed connection: HTTP/1.1 or HTTP/2, as ALPN chose. No HTTP/3, no
//! `Upgrade`, no `CONNECT`. One connection per hop; pooling by security scope is slice 19's.

use bma_types::Code;
use bytes::Bytes;
use http::header::HOST;
use http::{HeaderMap, HeaderValue, Method, Request, Response, Uri};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};

use crate::dial::Dialed;
use crate::url::BoundUrl;

/// What goes on the wire for one hop. Every byte of the target comes from a [`BoundUrl`].
pub(crate) struct Wire<'a> {
    pub method: Method,
    pub url: &'a BoundUrl,
    pub target: &'a str,
    pub headers: HeaderMap,
    pub body: Bytes,
}

/// Sends `wire` on `dialed` and returns the response head with its streaming body.
pub(crate) async fn send(dialed: Dialed, wire: Wire<'_>) -> Result<Response<Incoming>, Code> {
    let authority = wire.url.authority();
    let io = TokioIo::new(dialed.stream);
    let (uri, host) = if dialed.http2 {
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
    if dialed.http2 {
        let (mut sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
                .await
                .map_err(|_| Code::HostUnreachable)?;
        tokio::spawn(async move {
            let _closed = connection.await;
        });
        sender
            .send_request(request)
            .await
            .map_err(|_| Code::HostUnreachable)
    } else {
        let (mut sender, connection) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|_| Code::HostUnreachable)?;
        tokio::spawn(async move {
            let _closed = connection.await;
        });
        sender
            .send_request(request)
            .await
            .map_err(|_| Code::HostUnreachable)
    }
}
