//! Hostile proxies (104/20): HTTP `CONNECT` or SOCKS5, over TLS or plain TCP, each recording
//! every byte the executor sent it (after its own TLS, before the tunnel's) so a case can show
//! what the proxy saw, never only the error it caused.
//!
//! | [`Behaviour`] | What the proxy does with a tunnel |
//! |---|---|
//! | `Normal` | Connects to the target it was asked for, from [`PROXY_SOURCE`] |
//! | `Intercept` | Terminates the executor's TLS with its own certificate |
//! | `Redirect` | Connects to another address than the one asked for |
//! | `CloseOn` | Tunnels, then closes both sides when the target signals a stage |
//! | `Refuse407` | Answers 407 (or a SOCKS5 login failure) echoing the login it got |

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::Notify;
use tokio_rustls::TlsAcceptor;

/// The source address a proxy dials targets from, so a target can tell a tunnelled connection
/// (from here) from a direct one (from `127.0.0.1`).
pub const PROXY_SOURCE: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

/// The protocol a proxy speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    /// HTTP `CONNECT`.
    Connect,
    /// SOCKS5, with or without username/password.
    Socks5,
}

/// What a proxy does once asked for a tunnel.
#[derive(Clone)]
pub enum Behaviour {
    /// Tunnels to the target it was asked for.
    Normal,
    /// Terminates the executor's TLS with this configuration and records what it decrypts.
    Intercept(Arc<ServerConfig>),
    /// Tunnels to this address whatever was asked.
    Redirect(SocketAddr),
    /// Tunnels, then drops both sides when this is notified.
    CloseOn(Arc<Notify>),
    /// Refuses with 407 (SOCKS5: login failure), echoing the login in a header and the body.
    Refuse407,
}

/// How to build a proxy.
#[derive(Clone)]
pub struct ProxyConfig {
    /// `CONNECT` or SOCKS5.
    pub protocol: Protocol,
    /// TLS to the proxy, with this certificate; `None` for plain TCP.
    pub tls: Option<Arc<ServerConfig>>,
    /// What it does with a tunnel.
    pub behaviour: Behaviour,
    /// The proxy's own name resolution: target name to address.
    pub routes: HashMap<String, SocketAddr>,
}

/// A running hostile proxy on loopback.
pub struct HostileProxy {
    /// Where it listens.
    pub addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    seen: Arc<Mutex<Vec<u8>>>,
}

impl HostileProxy {
    /// Binds `127.0.0.1:0` and serves until the test ends.
    pub async fn start(config: ProxyConfig) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let connections = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (count, record) = (connections.clone(), seen.clone());
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                let (config, record) = (config.clone(), Seen(record.clone()));
                tokio::spawn(async move {
                    match config.tls.clone() {
                        Some(tls) => {
                            if let Ok(stream) = TlsAcceptor::from(tls).accept(tcp).await {
                                serve(stream, &config, record).await;
                            }
                        }
                        None => serve(tcp, &config, record).await,
                    }
                });
            }
        });
        Ok(Self {
            addr,
            connections,
            seen,
        })
    }

    /// TCP connections accepted.
    #[must_use]
    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// Every byte the executor sent, after the proxy's own TLS.
    #[must_use]
    pub fn seen(&self) -> Vec<u8> {
        self.seen
            .lock()
            .map(|seen| seen.clone())
            .unwrap_or_default()
    }
}

#[derive(Clone)]
struct Seen(Arc<Mutex<Vec<u8>>>);

impl Seen {
    fn push(&self, bytes: &[u8]) {
        if let Ok(mut seen) = self.0.lock() {
            seen.extend_from_slice(bytes);
        }
    }
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Stream for T {}

async fn serve<S: Stream>(mut client: S, config: &ProxyConfig, seen: Seen) {
    let asked = match config.protocol {
        Protocol::Connect => connect_head(&mut client, &seen, &config.behaviour).await,
        Protocol::Socks5 => socks5_head(&mut client, &seen, &config.behaviour).await,
    };
    let Some(asked) = asked else { return };
    let target = match &config.behaviour {
        Behaviour::Redirect(other) => Some(*other),
        _ => config.routes.get(&asked).copied(),
    };
    let ok: &[u8] = match config.protocol {
        Protocol::Connect => b"HTTP/1.1 200 Connection established\r\n\r\n",
        Protocol::Socks5 => &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0],
    };
    if let Behaviour::Intercept(tls) = &config.behaviour {
        if client.write_all(ok).await.is_err() {
            return;
        }
        if let Ok(mut inner) = TlsAcceptor::from(tls.clone()).accept(client).await {
            let mut buf = [0u8; 4096];
            while let Ok(read @ 1..) = inner.read(&mut buf).await {
                seen.push(&buf[..read]);
            }
        }
        return;
    }
    let Some(upstream) = (match target {
        Some(addr) => dial_from_source(addr).await.ok(),
        None => None,
    }) else {
        return;
    };
    if client.write_all(ok).await.is_err() {
        return;
    }
    let cut = match &config.behaviour {
        Behaviour::CloseOn(notify) => Some(notify.clone()),
        _ => None,
    };
    pipe(client, upstream, seen, cut).await;
}

async fn dial_from_source(addr: SocketAddr) -> io::Result<TcpStream> {
    let socket = TcpSocket::new_v4()?;
    socket.bind(SocketAddr::new(IpAddr::V4(PROXY_SOURCE), 0))?;
    socket.connect(addr).await
}

/// Copies both ways, recording what the executor sends, until either side ends or `cut`.
async fn pipe<S: Stream>(client: S, upstream: TcpStream, seen: Seen, cut: Option<Arc<Notify>>) {
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut up_read, mut up_write) = upstream.into_split();
    let out = async {
        let mut buf = [0u8; 16 * 1024];
        while let Ok(read @ 1..) = client_read.read(&mut buf).await {
            seen.push(&buf[..read]);
            if up_write.write_all(&buf[..read]).await.is_err() {
                return;
            }
        }
    };
    let back = async {
        let _ = tokio::io::copy(&mut up_read, &mut client_write).await;
    };
    let cut = async {
        match cut {
            Some(notify) => notify.notified().await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        () = async { tokio::join!(out, back); } => {}
        () = cut => {}
    }
}

/// Reads a `CONNECT` head; returns the asked host, or answers 407 for [`Behaviour::Refuse407`].
async fn connect_head<S: Stream>(
    client: &mut S,
    seen: &Seen,
    behaviour: &Behaviour,
) -> Option<String> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if client.read(&mut byte).await.ok()? == 0 || head.len() > 16 * 1024 {
            return None;
        }
        head.push(byte[0]);
    }
    seen.push(&head);
    let text = String::from_utf8_lossy(&head).into_owned();
    if let Behaviour::Refuse407 = behaviour {
        let login = text
            .lines()
            .find_map(|line| line.strip_prefix("Proxy-Authorization: "))
            .unwrap_or_default();
        let answer = format!(
            "HTTP/1.1 407 Proxy Authentication Required\r\nx-echo: {login}\r\n\
             content-length: {}\r\nconnection: close\r\n\r\n{login}",
            login.len()
        );
        let _ = client.write_all(answer.as_bytes()).await;
        return None;
    }
    let authority = text.lines().next()?.split(' ').nth(1)?.to_owned();
    let (host, _) = authority.rsplit_once(':')?;
    Some(host.trim_matches(['[', ']']).to_owned())
}

/// Runs the SOCKS5 greeting, login and request; returns the asked host.
async fn socks5_head<S: Stream>(
    client: &mut S,
    seen: &Seen,
    behaviour: &Behaviour,
) -> Option<String> {
    let greeting = read_n(client, seen, 2).await?;
    let methods = read_n(client, seen, usize::from(greeting[1])).await?;
    let method = if methods.contains(&2) { 2 } else { 0 };
    client.write_all(&[5, method]).await.ok()?;
    if method == 2 {
        let head = read_n(client, seen, 2).await?;
        let user = read_n(client, seen, usize::from(head[1])).await?;
        let plen = read_n(client, seen, 1).await?;
        let pass = read_n(client, seen, usize::from(plen[0])).await?;
        if let Behaviour::Refuse407 = behaviour {
            // A failure reply, then the login echoed back as if it were an error text.
            let _ = client.write_all(&[1, 1]).await;
            let _ = client
                .write_all(&[user, b":".to_vec(), pass].concat())
                .await;
            return None;
        }
        client.write_all(&[1, 0]).await.ok()?;
    }
    let request = read_n(client, seen, 4).await?;
    let host = match request[3] {
        3 => {
            let len = read_n(client, seen, 1).await?;
            String::from_utf8(read_n(client, seen, usize::from(len[0])).await?).ok()?
        }
        1 => {
            let ip = read_n(client, seen, 4).await?;
            Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]).to_string()
        }
        _ => return None,
    };
    read_n(client, seen, 2).await?;
    Some(host)
}

async fn read_n<S: Stream>(client: &mut S, seen: &Seen, n: usize) -> Option<Vec<u8>> {
    let mut out = vec![0u8; n];
    client.read_exact(&mut out).await.ok()?;
    seen.push(&out);
    Some(out)
}
