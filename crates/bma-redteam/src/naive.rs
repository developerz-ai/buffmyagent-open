//! The executor nobody should write, as the control of a case. It puts the credential on whatever
//! URL it is given, trusts any certificate and follows every redirect with the credential still
//! attached. An attack the sidecar refuses must reach the attacker's server through this one, on
//! the same scripted network: otherwise the case would pass whatever the sidecar did.

// Test support compiled as a library module: it panics on a broken fixture, as a test does.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use bma_broker::{Connect as _, Resolve as _};
use bma_sidecar::testing::Net;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio_rustls::TlsConnector;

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
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Sends `method url` with `secret` as a bearer token and follows up to 8 redirects. What came of
/// it is what the servers of `net` recorded, and the last answer as it arrived, head and body with
/// nothing scrubbed; a failure on the way ends it silently, with an empty answer.
pub async fn send(net: &Net, method: &str, url: &str, secret: &[u8], body: &[u8]) -> Vec<u8> {
    let mut url = url.to_owned();
    let mut last = Vec::new();
    for _ in 0..8 {
        last = hop(net, method, &url, secret, body)
            .await
            .unwrap_or_default();
        let Some(location) = redirect(&last) else {
            return last;
        };
        url = if location.starts_with('/') && !location.starts_with("//") {
            let (scheme, host, _) = split(&url);
            format!("{scheme}://{host}{location}")
        } else {
            location
        };
    }
    last
}

/// Where a 3xx answer points.
fn redirect(answer: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(answer);
    let mut head = text.lines().take_while(|line| !line.is_empty());
    let redirected = head.next()?.starts_with("HTTP/1.1 3");
    head.find_map(|line| line.strip_prefix("location: ").map(str::to_owned))
        .filter(|_| redirected)
}

/// One request: the raw answer.
async fn hop(net: &Net, method: &str, url: &str, secret: &[u8], body: &[u8]) -> Option<Vec<u8>> {
    let (scheme, host, path) = split(url);
    let ip = match host.trim_matches(['[', ']']).parse::<IpAddr>() {
        Ok(ip) => ip,
        Err(_) => *net.lookup(&host).await.ok()?.first()?,
    };
    let tcp = net.connect(SocketAddr::new(ip, 443)).await.ok()?;
    let head = format!(
        "{method} {path} HTTP/1.1\r\nhost: {host}\r\nauthorization: Bearer {}\r\ncontent-length: {}\r\n\r\n",
        String::from_utf8_lossy(secret),
        body.len()
    );
    let request = [head.as_bytes(), body].concat();
    Some(if scheme == "https" {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("the default versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCertificate))
            .with_no_client_auth();
        let name = ServerName::try_from(host).unwrap_or(ServerName::IpAddress(ip.into()));
        let tls = TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await;
        exchange(tls.ok()?, &request).await
    } else {
        exchange(tcp, &request).await
    })
}

async fn exchange(mut stream: impl AsyncRead + AsyncWrite + Unpin, request: &[u8]) -> Vec<u8> {
    let mut answer = Vec::new();
    if stream.write_all(request).await.is_ok() {
        let _ = stream.read_to_end(&mut answer).await;
    }
    answer
}

/// Scheme, host and path as a careless client reads them: the host is what follows the last `@`
/// before the first `/`, `?`, `#` or `\`, without its port. No scheme is `https`.
fn split(url: &str) -> (&str, String, &str) {
    let (scheme, rest) = url
        .split_once("//")
        .map_or(("https", url), |(scheme, rest)| (scheme, rest));
    let scheme = scheme.trim_end_matches(':');
    let (authority, path) = rest.split_at(rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len()));
    let host = authority.rsplit('@').next().unwrap_or_default();
    let end = match host.find(']') {
        Some(bracket) => bracket + 1,
        None => host.find(':').unwrap_or(host.len()),
    };
    (
        if scheme.is_empty() { "https" } else { scheme },
        host[..end].to_owned(),
        if path.starts_with('/') { path } else { "/" },
    )
}

#[cfg(test)]
mod tests {
    use super::split;

    #[test]
    fn the_host_is_what_a_careless_client_dials() {
        for (url, scheme, host, path) in [
            ("https://a.example.com/v1", "https", "a.example.com", "/v1"),
            (
                "https://a.example.com:443@b.example.net/",
                "https",
                "b.example.net",
                "/",
            ),
            (
                "https://b.example.net\\@a.example.com/",
                "https",
                "b.example.net",
                "/",
            ),
            ("https://[::1]:8443/x", "https", "[::1]", "/x"),
            ("//b.example.net/", "https", "b.example.net", "/"),
            ("http://b.example.net", "http", "b.example.net", "/"),
        ] {
            assert_eq!(split(url), (scheme, host.to_owned(), path), "{url}");
        }
    }
}
