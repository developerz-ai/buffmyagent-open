//! A call that fails is where text of the other side is most likely carried along. Here a call
//! fails on TLS, on a body that stops, on one that ends early and on a reset, while the server has
//! already echoed the credential: neither it, nor what was sent, nor what the server said is in the
//! refusal or in any log line at `TRACE`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod log_support;
mod support;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bma_broker::{Credential, Injection, Scope, SecretBytes};
use bma_types::Code;
use bytes::Bytes;
use http::Method;
use log_support::{held_in, record};
use rustls::ServerConfig;
use support::{BOUND_IP, Net, Pki, Server, binding, broker, call, reply};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const SECRET: &[u8] = b"canary-credential-0001";
const SENT: &[u8] = b"canary-sent-in-the-body-0002";
const SAID: &[u8] = b"canary-said-by-the-server-0003";
const HOST: &str = "api.example.com";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Ending {
    /// The connection stays open and nothing more comes.
    Stall,
    /// The connection is closed before the body is whole.
    Close,
    /// The connection is reset.
    Reset,
}

/// A TLS server that reads the start of a request, answers `answered` of a response that echoes
/// it, and ends as `ending` says.
async fn failing(config: Arc<ServerConfig>, answers: bool, ending: Ending) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = TlsAcceptor::from(config).accept(tcp).await.unwrap();
        let mut head = vec![0u8; 1024];
        let read = tls.read(&mut head).await.unwrap();
        head.truncate(read);
        if answers {
            let mut response = format!(
                "HTTP/1.1 200 X\r\ncontent-length: {}\r\nx-request-id: {}\r\n\r\n",
                read + 5_000,
                String::from_utf8_lossy(SAID),
            )
            .into_bytes();
            response.extend_from_slice(&head);
            tls.write_all(&response).await.unwrap();
            tls.flush().await.unwrap();
        }
        match ending {
            Ending::Stall => tokio::time::sleep(Duration::from_secs(60)).await,
            Ending::Close => tls.shutdown().await.unwrap(),
            // Closed with most of the request unread: the kernel answers with a reset.
            Ending::Reset => drop(tls),
        }
    });
    addr
}

/// The refusal of one call to `addr`, and everything it says.
async fn refused(addr: SocketAddr, trusted: &Pki, injection: &Injection) -> (Code, String) {
    let net = Arc::new(Net::default());
    net.answer(HOST, &[&[BOUND_IP]]).route(BOUND_IP, addr);
    let secret = SecretBytes::new(SECRET.to_vec());
    let (hosts, scope) = (binding(&[HOST]), Scope::default());
    let mut request = call("https://api.example.com/v1/items", &hosts, &scope);
    request.method = Method::POST;
    // Larger than any buffer on the way, so a server that stops reading leaves some of it.
    request.body = Bytes::from(SENT.repeat(20_000));
    // The deadline is what ends a call the server never answers.
    request.limits.idle = Duration::from_millis(400);
    request.limits.deadline = Duration::from_secs(3);
    request.credential = Some(Credential {
        injection,
        secret: &secret,
    });
    match broker(&net, trusted).fetch(request).await {
        Err(refusal) => (refusal.code, format!("{refusal:?} {}", refusal.code)),
        Ok(fetched) => {
            let head = format!("{:?} {}", fetched.headers, fetched.final_url);
            match fetched.body.collect().await {
                Err(code) => (code, format!("{code:?} {code} {head}")),
                Ok(body) => panic!("the call did not fail: {} bytes", body.len()),
            }
        }
    }
}

#[tokio::test]
async fn a_failed_call_leaves_nothing_in_the_log() {
    let log = record();
    let pki = Pki::new();
    let api = || pki.server(&[HOST], &[b"http/1.1"]);
    let query = Injection::Query { name: "key".into() };
    for injection in [&Injection::Bearer, &query] {
        // A certificate nobody we trust signed, and one that names another host.
        let answer = || Arc::new(|_: &support::Recorded| reply(200, &[], b"ok"));
        let stranger = Server::start(Pki::new().server(&[HOST], &[b"http/1.1"]), answer()).await;
        let other = Server::start(pki.server(&["other.example.com"], &[]), answer()).await;
        for server in [&stranger, &other] {
            let (code, text) = refused(server.addr, &pki, injection).await;
            assert_eq!(code, Code::HostTls, "{text}");
            assert!(
                held_in(text.as_bytes(), &[SECRET, SENT]).is_empty(),
                "{text}"
            );
            assert!(
                server.requests().is_empty(),
                "the request left all the same"
            );
        }
        for (answers, ending) in [
            (true, Ending::Stall),
            (true, Ending::Close),
            (true, Ending::Reset),
            (false, Ending::Stall),
            (false, Ending::Close),
            (false, Ending::Reset),
        ] {
            let addr = failing(api(), answers, ending).await;
            let (code, text) = refused(addr, &pki, injection).await;
            let wanted = match ending {
                Ending::Stall => Code::HostTimeout,
                Ending::Close | Ending::Reset => Code::HostUnreachable,
            };
            assert_eq!(code, wanted, "answers {answers}, {ending:?}: {text}");
            let held = held_in(text.as_bytes(), &[SECRET, SENT]);
            assert!(held.is_empty(), "answers {answers}, {ending:?}: {text}");
        }
    }
    log.assert_free_of(&[SECRET, SENT, SAID]);
}
