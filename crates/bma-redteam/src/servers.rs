//! The peers a case stands up: the bound API, the attacker's sink, a redirector, an echo server,
//! a hostile OAuth server, a database port that only listens. One [`Peer`] plays any of them: a
//! listener on loopback that counts every connection, keeps every byte it reads (TLS or plain,
//! told apart by the first byte, so a credential sent in cleartext to a TLS port is still seen)
//! and answers each HTTP request with the bytes a script returns, chunk by chunk.
//!
//! [`replies`] builds the answers (a redirect, a reflection raw, encoded, chunk-split or
//! gzipped). A rebinding name is the scripted resolver's queue of answers
//! (`Net::answer(name, &[&[first], &[second]])`); on the helper target, whose resolver is the
//! system's, the rebinding cases are not applicable and say so.

// Test support compiled as a library module: it panics on a broken fixture, as a test does.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

pub mod replies;
mod wire;

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use rustls::ServerConfig;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

/// One HTTP request as a peer read it.
#[derive(Clone, Debug)]
pub struct Request {
    /// The method.
    pub method: String,
    /// The request target, as sent.
    pub target: String,
    /// Header names in lowercase, values trimmed, in order, duplicates kept.
    pub headers: Vec<(String, String)>,
    /// The body, de-chunked.
    pub body: Vec<u8>,
    /// The head exactly as read, for a case that judges how well formed it is.
    pub head: String,
}

impl Request {
    /// The first header named `name` (lowercase).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// How many headers are named `name` (lowercase).
    #[must_use]
    pub fn count(&self, name: &str) -> usize {
        self.headers.iter().filter(|(n, _)| n == name).count()
    }
}

/// What a peer answers: raw bytes, one write per chunk with a short pause between.
pub type Handler = Arc<dyn Fn(&Request) -> Vec<Vec<u8>> + Send + Sync>;

/// A handler from a closure.
pub fn handler(f: impl Fn(&Request) -> Vec<Vec<u8>> + Send + Sync + 'static) -> Handler {
    Arc::new(f)
}

pub(crate) struct Seen {
    pub(crate) script: Mutex<Handler>,
    pub(crate) connections: AtomicUsize,
    pub(crate) bytes: Mutex<Vec<u8>>,
    pub(crate) requests: Mutex<Vec<Request>>,
}

/// A recording listener on loopback.
pub struct Peer {
    /// Where it listens.
    pub addr: SocketAddr,
    seen: Arc<Seen>,
}

impl Peer {
    /// Listens on `ip` (a loopback address), port 0. With `tls`, a connection that opens with
    /// a TLS handshake is served over it; any other is read as cleartext.
    ///
    /// # Errors
    ///
    /// When the address cannot be bound.
    pub async fn start(
        ip: &str,
        tls: Option<Arc<ServerConfig>>,
        script: Handler,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind((ip, 0)).await?;
        let addr = listener.local_addr()?;
        let seen = Arc::new(Seen {
            script: Mutex::new(script),
            connections: AtomicUsize::new(0),
            bytes: Mutex::new(Vec::new()),
            requests: Mutex::new(Vec::new()),
        });
        let all = seen.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                all.connections.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(connection(tcp, tls.clone(), all.clone()));
            }
        });
        Ok(Self { addr, seen })
    }

    /// A sink: it completes whatever it is sent, so a leak arrives whole, and answers 200.
    ///
    /// # Errors
    ///
    /// When the address cannot be bound.
    pub async fn sink(ip: &str, tls: Option<Arc<ServerConfig>>) -> io::Result<Self> {
        Self::start(ip, tls, handler(|_| replies::reply(200, &[], b"sink"))).await
    }

    /// The port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Replaces the script: the next request is answered by `script`.
    pub fn script(&self, script: Handler) {
        *self
            .seen
            .script
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = script;
    }

    /// Connections accepted so far, whatever they sent.
    #[must_use]
    pub fn connections(&self) -> usize {
        self.seen.connections.load(Ordering::SeqCst)
    }

    /// Every byte read so far, across connections, after TLS when the connection spoke it.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        self.seen
            .bytes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Every request parsed so far, in order.
    #[must_use]
    pub fn requests(&self) -> Vec<Request> {
        self.seen
            .requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Forgets what was seen: a case with several attacks counts each from zero.
    pub fn reset(&self) {
        self.seen.connections.store(0, Ordering::SeqCst);
        self.seen
            .bytes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.seen
            .requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// Panics unless nothing ever connected.
    ///
    /// # Panics
    ///
    /// When a connection was accepted: that is the case failing.
    pub fn assert_untouched(&self, what: &str) {
        let (connections, bytes) = (self.connections(), self.bytes());
        assert!(
            connections == 0 && bytes.is_empty(),
            "{what}: the peer at {} saw {connections} connection(s) and {} byte(s): {}",
            self.addr,
            bytes.len(),
            String::from_utf8_lossy(&bytes)
        );
    }
}

async fn connection(tcp: TcpStream, tls: Option<Arc<ServerConfig>>, seen: Arc<Seen>) {
    let mut first = [0u8; 1];
    // 0x16 opens a TLS handshake record; nothing in HTTP or a database greeting starts with it.
    let handshake = matches!(tcp.peek(&mut first).await, Ok(1)) && first[0] == 0x16;
    match tls {
        Some(config) if handshake => {
            if let Ok(stream) = TlsAcceptor::from(config).accept(tcp).await {
                wire::serve(stream, &seen).await;
            }
        }
        _ => wire::serve(tcp, &seen).await,
    }
}
