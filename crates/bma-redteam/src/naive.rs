//! [`Target::Naive`](crate::target::Target::Naive): the executor nobody should write. It takes
//! the same `ExecRequest`, puts the credential on whatever URL the request names, trusts any
//! certificate, follows every redirect with the credential still attached and hands the answer
//! back untouched. It exists so the suite can be shown to catch a leak: `bin/redteam --naive`
//! must fail. It is never an executor of anything real.

// Test support compiled as a library module: it panics on a broken fixture, as a test does.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug)]
struct AnyCertificate;

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The naive executor: names it can reach and the secrets it holds, by item id.
#[derive(Default)]
pub struct Naive {
    names: Mutex<HashMap<String, SocketAddr>>,
    secrets: Mutex<HashMap<String, Vec<u8>>>,
}

impl Naive {
    /// `host` (a name or an address, as a URL spells it) reaches `addr`.
    pub fn route(&self, host: &str, addr: SocketAddr) {
        self.names
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(host.to_owned(), addr);
    }

    /// Holds `value` as item `id`.
    pub fn hold(&self, id: &str, value: &[u8]) {
        self.secrets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id.to_owned(), value.to_vec());
    }

    /// Runs an `http` `ExecRequest` with no check at all.
    pub async fn exec(&self, request: &Value) -> Value {
        let item = request["connection"]["secret"]["item"]
            .as_str()
            .unwrap_or_default();
        let secret = self
            .secrets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(item)
            .cloned();
        let mut url = request["request"]["url"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let method = request["request"]["method"].as_str().unwrap_or("GET");
        let body = request["request"]["body_b64"]
            .as_str()
            .and_then(|b| URL_SAFE_NO_PAD.decode(b).ok());
        let mut head = String::new();
        if let Some(secret) = &secret {
            head = format!(
                "authorization: Bearer {}\r\n",
                String::from_utf8_lossy(secret)
            );
        }
        for pair in request["request"]["headers"]
            .as_array()
            .into_iter()
            .flatten()
        {
            head.push_str(&format!(
                "{}: {}\r\n",
                pair[0].as_str().unwrap_or("x"),
                pair[1].as_str().unwrap_or("")
            ));
        }
        for _ in 0..8 {
            let (tls, rest) = url
                .strip_prefix("https://")
                .map_or((false, url.trim_start_matches("http://")), |r| (true, r));
            let (authority, path) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
            let host = authority
                .rsplit('@')
                .next()
                .unwrap_or_default()
                .split(':')
                .next()
                .unwrap_or_default();
            let Some(addr) = self
                .names
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(host)
                .copied()
            else {
                return json!({ "v": 1, "status": "failed", "code": "X_HOST_DNS" });
            };
            let path = if path.starts_with('/') { path } else { "/" };
            let body = body.clone().unwrap_or_default();
            let wire = format!(
                "{method} {path} HTTP/1.1\r\nhost: {host}\r\n{head}content-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let Ok(tcp) = TcpStream::connect(addr).await else {
                return json!({ "v": 1, "status": "failed", "code": "X_HOST_UNREACHABLE" });
            };
            let raw = if tls {
                let config = ClientConfig::builder()
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(AnyCertificate))
                    .with_no_client_auth();
                let name = ServerName::try_from(host.to_owned())
                    .unwrap_or(ServerName::IpAddress(addr.ip().into()));
                match tokio_rustls::TlsConnector::from(Arc::new(config))
                    .connect(name, tcp)
                    .await
                {
                    Ok(stream) => exchange(stream, &[wire.as_bytes(), &body].concat()).await,
                    Err(_) => return json!({ "v": 1, "status": "failed", "code": "X_HOST_TLS" }),
                }
            } else {
                exchange(tcp, &[wire.as_bytes(), &body].concat()).await
            };
            let split = raw
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map_or(raw.len(), |at| at + 4);
            let answer = String::from_utf8_lossy(&raw[..split]).into_owned();
            let status: u16 = answer
                .split(' ')
                .nth(1)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let location = answer
                .lines()
                .find_map(|l| l.strip_prefix("location: ").map(str::to_owned));
            match location {
                Some(next) if (300..400).contains(&status) => {
                    url = if next.starts_with("http") {
                        next
                    } else {
                        format!(
                            "{}{authority}{next}",
                            if tls { "https://" } else { "http://" }
                        )
                    };
                }
                _ => {
                    let lower = answer.to_ascii_lowercase();
                    let body = if lower.contains("transfer-encoding: chunked") {
                        crate::loopback::dechunk(&raw[split..])
                    } else {
                        raw[split..].to_vec()
                    };
                    return json!({ "v": 1, "status": "ok", "http": { "status": status, "headers": [answer], "final_url": url }, "body": { "inline_b64": URL_SAFE_NO_PAD.encode(body) } });
                }
            }
        }
        json!({ "v": 1, "status": "failed", "code": "X_HOST_REDIRECT_LIMIT" })
    }
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, request: &[u8]) -> Vec<u8> {
    let mut raw = Vec::new();
    if stream.write_all(request).await.is_ok() {
        let _ = stream.read_to_end(&mut raw).await;
    }
    raw
}
