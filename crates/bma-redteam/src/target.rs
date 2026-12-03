//! [`Target`]: the upstream a proxy case calls. A TLS server on loopback that counts connections
//! by source address (a proxy dials from [`PROXY_SOURCE`](crate::proxies::PROXY_SOURCE), the
//! executor direct from `127.0.0.1`), records each request head, signals when it has read the
//! head and half the body, and answers with the head it read: what reached it, byte for byte.
//! A request to `/redirect` is answered `302` to `/done` on the same host.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use rustls::ServerConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio_rustls::TlsAcceptor;

/// A recording target.
pub struct Target {
    /// Where it listens.
    pub addr: SocketAddr,
    /// Notified once a request head was read.
    pub after_head: Arc<Notify>,
    /// Notified once half a request body was read.
    pub after_half_body: Arc<Notify>,
    sources: Arc<Mutex<Vec<IpAddr>>>,
    heads: Arc<Mutex<Vec<String>>>,
}

impl Target {
    /// Binds `127.0.0.1:0` and serves `config` until the test ends.
    pub async fn start(config: Arc<ServerConfig>) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let target = Self {
            addr,
            after_head: Arc::new(Notify::new()),
            after_half_body: Arc::new(Notify::new()),
            sources: Arc::new(Mutex::new(Vec::new())),
            heads: Arc::new(Mutex::new(Vec::new())),
        };
        let (sources, heads) = (target.sources.clone(), target.heads.clone());
        let (head_seen, half_seen) = (target.after_head.clone(), target.after_half_body.clone());
        tokio::spawn(async move {
            while let Ok((tcp, peer)) = listener.accept().await {
                if let Ok(mut sources) = sources.lock() {
                    sources.push(peer.ip());
                }
                let (acceptor, heads) = (TlsAcceptor::from(config.clone()), heads.clone());
                let (head_seen, half_seen) = (head_seen.clone(), half_seen.clone());
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut head = Vec::new();
                    let mut byte = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        match tls.read(&mut byte).await {
                            Ok(1) => head.push(byte[0]),
                            _ => return,
                        }
                    }
                    let text = String::from_utf8_lossy(&head).into_owned();
                    if let Ok(mut heads) = heads.lock() {
                        heads.push(text.clone());
                    }
                    head_seen.notify_one();
                    let length = content_length(&text);
                    let mut body = vec![0u8; 16 * 1024];
                    let mut read_so_far = 0;
                    while read_so_far < length {
                        match tls.read(&mut body).await {
                            Ok(read @ 1..) => read_so_far += read,
                            _ => return,
                        }
                        if read_so_far * 2 >= length {
                            half_seen.notify_one();
                        }
                    }
                    let answer = if text.starts_with("GET /redirect ") {
                        "HTTP/1.1 302 Found\r\nlocation: /done\r\ncontent-length: 0\r\n\
                         connection: close\r\n\r\n"
                            .to_owned()
                    } else {
                        format!(
                            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}",
                            text.len()
                        )
                    };
                    let _ = tls.write_all(answer.as_bytes()).await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        Ok(target)
    }

    /// The source address of every connection, in order.
    #[must_use]
    pub fn sources(&self) -> Vec<IpAddr> {
        self.sources
            .lock()
            .map(|sources| sources.clone())
            .unwrap_or_default()
    }

    /// Connections from `source`.
    #[must_use]
    pub fn connections_from(&self, source: IpAddr) -> usize {
        self.sources().iter().filter(|ip| **ip == source).count()
    }

    /// Every request head, as read.
    #[must_use]
    pub fn heads(&self) -> Vec<String> {
        self.heads
            .lock()
            .map(|heads| heads.clone())
            .unwrap_or_default()
    }
}

fn content_length(head: &str) -> usize {
    head.lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse().ok())
        .unwrap_or(0)
}
