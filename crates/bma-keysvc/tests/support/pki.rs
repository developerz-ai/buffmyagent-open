//! The fake Google behind TLS, reached through `bma-broker`: a test certificate authority, one
//! server certificate for the four Google hosts, a resolver that answers them with a public
//! address no test dials for real, and a connector that routes that address to the local server.
//! Shaped after `bma-shim`'s and `bma-broker`'s test support.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use bma_broker::{Broker, Connect, Connecting, Lookup, Profile, Resolve, Trust};
use bma_keysvc::gcp::GOOGLE_HOSTS;
use bma_types::Code;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

use super::google::{Google, Seen};

/// The address the Google hosts resolve to. Public, so the cloud profile admits it.
const ROUTED: [u8; 4] = [23, 0, 0, 1];

/// The fake Google on TLS, and what was dialed.
pub struct TlsGoogle {
    pub google: Arc<Google>,
    pub addr: SocketAddr,
    pub dialed: Arc<Mutex<Vec<SocketAddr>>>,
    trust: Trust,
}

impl TlsGoogle {
    /// Starts the server on `runtime`.
    pub fn start(runtime: &tokio::runtime::Runtime) -> Self {
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = CertifiedIssuer::self_signed(ca_params, KeyPair::generate().unwrap()).unwrap();
        let key = KeyPair::generate().unwrap();
        let names: Vec<String> = GOOGLE_HOSTS.iter().map(|h| (*h).to_owned()).collect();
        let cert = CertificateParams::new(names)
            .unwrap()
            .signed_by(&key, &ca)
            .unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let mut roots = RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let google = Arc::new(Google::new());
        let addr = runtime.block_on(serve(Arc::new(config), google.clone()));
        Self {
            google,
            addr,
            dialed: Arc::default(),
            trust: Trust::with_roots(roots).unwrap(),
        }
    }

    /// A cloud broker whose network leads to this server.
    pub fn broker(&self) -> Broker {
        let net = Arc::new(Net {
            to: self.addr,
            dialed: self.dialed.clone(),
        });
        Broker {
            resolver: net.clone(),
            connect: net,
            trust: self.trust.clone(),
            profile: Profile::Cloud { deny: Vec::new() },
        }
    }
}

struct Net {
    to: SocketAddr,
    dialed: Arc<Mutex<Vec<SocketAddr>>>,
}

impl Resolve for Net {
    fn lookup<'a>(&'a self, name: &'a str) -> Lookup<'a> {
        let answer = GOOGLE_HOSTS
            .contains(&name)
            .then(|| vec![IpAddr::from(ROUTED)]);
        Box::pin(async move { answer.ok_or(Code::HostDns) })
    }
}

impl Connect for Net {
    fn connect(&self, addr: SocketAddr) -> Connecting {
        self.dialed.lock().unwrap().push(addr);
        let to = self.to;
        Box::pin(TcpStream::connect(to))
    }
}

async fn serve(config: Arc<ServerConfig>, google: Arc<Google>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let (acceptor, google) = (TlsAcceptor::from(config.clone()), google.clone());
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let host = tls.get_ref().1.server_name().unwrap_or_default().to_owned();
                let Some(seen) = read_request(&mut tls, host).await else {
                    return;
                };
                let (status, body) = google.answer(seen);
                let head = format!(
                    "HTTP/1.1 {status} X\r\nconnection: close\r\ncontent-length: {}\r\n\r\n",
                    body.len()
                );
                let _ = tls.write_all(&[head.into_bytes(), body].concat()).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    addr
}

async fn read_request<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    host: String,
) -> Option<Seen> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).await.ok()? == 0 {
            return None;
        }
        buf.push(byte[0]);
    }
    let head = String::from_utf8(buf).ok()?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, target) = (first.next()?.to_owned(), first.next()?.to_owned());
    let headers: Vec<(String, String)> = lines
        .filter(|l| !l.is_empty())
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    let header = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
    };
    let length = header("content-length").map_or(0, |v| v.parse().unwrap_or(0));
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).await.ok()?;
    Some(Seen {
        method,
        host,
        target,
        bearer: header("authorization").and_then(|v| v.strip_prefix("Bearer ").map(str::to_owned)),
        content_type: header("content-type"),
        body,
    })
}
