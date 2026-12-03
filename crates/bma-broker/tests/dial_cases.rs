//! The dial: TLS against the trusted roots with the server name from the URL, HTTP/2 through
//! ALPN, and the refusals for each way a connection fails.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::sync::Arc;

use bma_broker::{Broker, Credential, Injection, Scope, SecretBytes, Trust};
use bma_types::Code;
use support::{BOUND_IP, Net, Pki, Server, binding, broker, call, reply};

#[tokio::test]
async fn a_certificate_for_another_name_is_refused() {
    let pki = Pki::new();
    let server = Server::start(
        pki.server(&["other.example.com"], &[b"http/1.1"]),
        Arc::new(|_| reply(200, &[], b"")),
    )
    .await;
    let net = Arc::new(Net::default());
    net.answer("api.example.com", &[&[BOUND_IP]])
        .route(BOUND_IP, server.addr);
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    let refusal = broker(&net, &pki)
        .fetch(call("https://api.example.com/", &hosts, &scope))
        .await
        .err()
        .unwrap();
    assert_eq!(refusal.code, Code::HostTls);
    assert!(server.requests().is_empty());
}

#[tokio::test]
async fn a_certificate_from_an_untrusted_authority_is_refused() {
    let (pki, stranger) = (Pki::new(), Pki::new());
    let server = Server::start(
        stranger.server(&["api.example.com"], &[b"http/1.1"]),
        Arc::new(|_| reply(200, &[], b"")),
    )
    .await;
    let net = Arc::new(Net::default());
    net.answer("api.example.com", &[&[BOUND_IP]])
        .route(BOUND_IP, server.addr);
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    let refusal = broker(&net, &pki)
        .fetch(call("https://api.example.com/", &hosts, &scope))
        .await
        .err()
        .unwrap();
    assert_eq!(refusal.code, Code::HostTls);
    // The bundled roots do not trust a test authority either.
    let bundled = Broker {
        trust: Trust::bundled().unwrap(),
        ..broker(&net, &pki)
    };
    let refusal = bundled
        .fetch(call("https://api.example.com/", &hosts, &scope))
        .await
        .err()
        .unwrap();
    assert_eq!(refusal.code, Code::HostTls);
}

#[tokio::test]
async fn no_answering_address_is_unreachable_and_an_unknown_name_is_dns() {
    let pki = Pki::new();
    let net = Arc::new(Net::default());
    net.answer("api.example.com", &[&[BOUND_IP]]);
    let (hosts, scope) = (
        binding(&["api.example.com", "gone.example.com"]),
        Scope::default(),
    );
    let refusal = broker(&net, &pki)
        .fetch(call("https://api.example.com/", &hosts, &scope))
        .await
        .err()
        .unwrap();
    assert_eq!(refusal.code, Code::HostUnreachable);
    let refusal = broker(&net, &pki)
        .fetch(call("https://gone.example.com/", &hosts, &scope))
        .await
        .err()
        .unwrap();
    assert_eq!(refusal.code, Code::HostDns);
}

#[tokio::test]
async fn the_first_hop_outside_the_binding_is_not_bound() {
    let pki = Pki::new();
    let net = Arc::new(Net::default());
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    let refusal = broker(&net, &pki)
        .fetch(call("https://api.example.com.evil.net/", &hosts, &scope))
        .await
        .err()
        .unwrap();
    assert_eq!(refusal.code, Code::HostNotBound);
    assert_eq!(net.lookups.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test]
async fn http2_is_spoken_when_the_server_chooses_it() {
    let pki = Pki::new();
    let addr = support::h2_echo_server(&pki).await;
    let net = Arc::new(Net::default());
    net.answer("api.example.com", &[&[BOUND_IP]])
        .route(BOUND_IP, addr);
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    let (secret, injection) = (
        SecretBytes::new(b"canary-h2-secret".to_vec()),
        Injection::Bearer,
    );
    let mut request = call("https://api.example.com/v1", &hosts, &scope);
    request.credential = Some(Credential {
        injection: &injection,
        secret: &secret,
    });
    let fetched = broker(&net, &pki).fetch(request).await.unwrap();
    let body = fetched.body.collect().await.unwrap();
    // The server echoed the credential; the caller reads it scrubbed.
    assert_eq!(body.as_ref(), b"true api.example.com Bearer [redacted]");
}

#[tokio::test]
async fn four_silent_addresses_do_not_use_up_the_dial() {
    let pki = Pki::new();
    let server = Server::start(
        pki.server(&["api.example.com"], &[b"http/1.1"]),
        Arc::new(|_| reply(200, &[], b"ok")),
    )
    .await;
    let silent = ["23.0.0.11", "23.0.0.12", "23.0.0.13", "23.0.0.14"];
    let net = Arc::new(Net::default());
    net.answer(
        "api.example.com",
        &[&[silent[0], silent[1], silent[2], silent[3], BOUND_IP]],
    )
    .route(BOUND_IP, server.addr);
    for ip in silent {
        net.silent(ip);
    }
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    // A fixed 3 s per address would spend 12 s on the silent four, past the 10 s dial.
    let fetched = broker(&net, &pki)
        .fetch(call("https://api.example.com/", &hosts, &scope))
        .await
        .unwrap();
    assert_eq!(fetched.status, 200);
    assert_eq!(net.dialed.lock().unwrap().len(), 5);
}
