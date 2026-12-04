//! A keep-alive HTTP/1.1 server on TLS for the pool tests: it serves many requests per connection,
//! so a reused connection shows as one accept. It counts accepts, connections still open,
//! requests, and requests in flight (the most at once), answers `status` after `delay`, and echoes
//! `{ "path", "auth", "id": "42" }`. Made-up values only.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use rustls::ServerConfig;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// What the server saw.
#[derive(Default)]
pub struct Seen {
    pub accepted: AtomicUsize,
    pub open: AtomicUsize,
    pub in_flight: AtomicUsize,
    pub most_in_flight: AtomicUsize,
    pub requests: Mutex<Vec<(String, Option<String>, Instant)>>,
    /// Answers wait while a test holds this for writing ([`KeepAlive::hold`]).
    pub hold: tokio::sync::RwLock<()>,
}

/// The server.
pub struct KeepAlive {
    pub addr: SocketAddr,
    pub seen: Arc<Seen>,
    /// The status answered from now on.
    pub status: Arc<AtomicU16>,
}

impl KeepAlive {
    pub fn accepted(&self) -> usize {
        self.seen.accepted.load(Ordering::SeqCst)
    }

    pub fn open(&self) -> usize {
        self.seen.open.load(Ordering::SeqCst)
    }

    pub fn requests(&self) -> usize {
        self.seen.requests.lock().unwrap().len()
    }

    pub fn paths(&self) -> Vec<String> {
        let requests = self.seen.requests.lock().unwrap();
        requests.iter().map(|(path, _, _)| path.clone()).collect()
    }

    pub fn arrivals(&self) -> Vec<Instant> {
        let requests = self.seen.requests.lock().unwrap();
        requests.iter().map(|(_, _, at)| *at).collect()
    }

    /// Holds every answer, past its delay, until the guard is dropped.
    pub async fn hold(&self) -> tokio::sync::RwLockWriteGuard<'_, ()> {
        self.seen.hold.write().await
    }

    pub fn most_in_flight(&self) -> usize {
        self.seen.most_in_flight.load(Ordering::SeqCst)
    }
}

async fn answer(
    request: Request<Incoming>,
    seen: Arc<Seen>,
    status: Arc<AtomicU16>,
    delay: Duration,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let path = request.uri().path().to_owned();
    let auth = request
        .headers()
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    seen.requests
        .lock()
        .unwrap()
        .push((path.clone(), auth.clone(), Instant::now()));
    let now = seen.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
    seen.most_in_flight.fetch_max(now, Ordering::SeqCst);
    tokio::time::sleep(delay).await;
    drop(seen.hold.read().await);
    seen.in_flight.fetch_sub(1, Ordering::SeqCst);
    let body = serde_json::json!({ "path": path, "auth": auth.is_some(), "id": "42" });
    Ok(Response::builder()
        .status(status.load(Ordering::SeqCst))
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap())
}

/// Starts the server with `config`, answering after `delay`.
pub async fn keep_alive(config: Arc<ServerConfig>, delay: Duration) -> KeepAlive {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Seen::default());
    let status = Arc::new(AtomicU16::new(200));
    let (seen_loop, status_loop) = (seen.clone(), status.clone());
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            seen_loop.accepted.fetch_add(1, Ordering::SeqCst);
            seen_loop.open.fetch_add(1, Ordering::SeqCst);
            let acceptor = TlsAcceptor::from(config.clone());
            let (seen, status) = (seen_loop.clone(), status_loop.clone());
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(tcp).await {
                    let service =
                        service_fn(|request| answer(request, seen.clone(), status.clone(), delay));
                    let _ = hyper::server::conn::http1::Builder::new()
                        .keep_alive(true)
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                }
                seen.open.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    KeepAlive { addr, seen, status }
}
