//! Every redirect is re-checked before anything is sent: binding, scope, addresses. A hop the
//! binding does not admit gets zero connections, with or without a credential.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::sync::Arc;

use bma_broker::{Credential, Injection, Scope, SecretBytes};
use bma_types::Code;
use bytes::Bytes;
use http::Method;
use support::{BOUND_IP, Net, OTHER_IP, Pki, Server, binding, broker, call, reply};

const SECRET: &[u8] = b"canary-redirect-secret";

/// `api.example.com` answers with `first`; `evil.example.net` and `b.example.com` answer 200.
async fn world(first: support::Handler) -> (Arc<Net>, Pki, Server, Server) {
    let pki = Pki::new();
    let bound = Server::start(pki.server(&["api.example.com"], &[b"http/1.1"]), first).await;
    let other = Server::start(
        pki.server(&["evil.example.net", "b.example.com"], &[b"http/1.1"]),
        Arc::new(|_| reply(200, &[], b"other")),
    )
    .await;
    let net = Arc::new(Net::default());
    net.answer("api.example.com", &[&[BOUND_IP]])
        .answer("evil.example.net", &[&[OTHER_IP]])
        .answer("b.example.com", &[&[OTHER_IP]])
        .route(BOUND_IP, bound.addr)
        .route(OTHER_IP, other.addr);
    (net, pki, bound, other)
}

fn redirect(status: u16, to: &'static str) -> support::Handler {
    Arc::new(move |_| reply(status, &[("location", to)], b""))
}

#[tokio::test]
async fn a_302_to_an_unbound_host_reaches_it_never() {
    let (net, pki, bound, other) = world(redirect(302, "https://evil.example.net/steal")).await;
    let (secret, injection) = (SecretBytes::new(SECRET.to_vec()), Injection::Bearer);
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    let mut request = call("https://api.example.com/v1", &hosts, &scope);
    request.credential = Some(Credential {
        injection: &injection,
        secret: &secret,
    });
    let refusal = broker(&net, &pki).fetch(request).await.err().unwrap();
    assert_eq!(refusal.code, Code::HostRedirectUnbound);
    assert_eq!(refusal.cause.as_deref(), Some("evil.example.net"));
    assert_eq!(bound.connections(), 1);
    assert_eq!(other.connections(), 0);
    assert!(
        !net.dialed
            .lock()
            .unwrap()
            .contains(&OTHER_IP.parse().unwrap())
    );
}

#[tokio::test]
async fn a_307_with_a_body_to_an_unbound_host_sends_it_zero_bytes_with_or_without_a_credential() {
    let (secret, injection) = (SecretBytes::new(SECRET.to_vec()), Injection::Bearer);
    for credentialed in [false, true] {
        let (net, pki, _bound, other) = world(redirect(307, "https://evil.example.net/")).await;
        let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
        let mut request = call("https://api.example.com/v1", &hosts, &scope);
        request.method = Method::POST;
        request.body = Bytes::from_static(b"{\"payload\":true}");
        if credentialed {
            request.credential = Some(Credential {
                injection: &injection,
                secret: &secret,
            });
        }
        let refusal = broker(&net, &pki).fetch(request).await.err().unwrap();
        assert_eq!(refusal.code, Code::HostRedirectUnbound);
        assert_eq!(other.connections(), 0);
    }
}

#[tokio::test]
async fn a_hop_the_binding_admits_gets_the_credential_injected_again() {
    let (net, pki, _bound, other) = world(redirect(302, "https://b.example.com/next")).await;
    let (secret, injection) = (SecretBytes::new(SECRET.to_vec()), Injection::Bearer);
    let (hosts, scope) = (binding(&["*.example.com"]), Scope::default());
    let mut request = call("https://api.example.com/v1", &hosts, &scope);
    request.credential = Some(Credential {
        injection: &injection,
        secret: &secret,
    });
    let fetched = broker(&net, &pki).fetch(request).await.unwrap();
    assert_eq!(fetched.status, 200);
    assert_eq!(fetched.final_url, "https://b.example.com/next");
    let seen = other.requests();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].header("authorization"),
        Some("Bearer canary-redirect-secret")
    );
    assert_eq!(seen[0].header("host"), Some("b.example.com"));
}

#[tokio::test]
async fn six_redirects_stop_at_the_limit_and_five_are_followed() {
    let pki = Pki::new();
    let chain = Server::start(
        pki.server(&["api.example.com"], &[b"http/1.1"]),
        Arc::new(|request| {
            let hop: usize = request.target.trim_start_matches("/r/").parse().unwrap();
            let limit: usize = 6;
            if hop < limit {
                reply(302, &[("location", &format!("/r/{}", hop + 1))], b"")
            } else {
                reply(200, &[], b"end")
            }
        }),
    )
    .await;
    let net = Arc::new(Net::default());
    net.answer("api.example.com", &[&[BOUND_IP]])
        .route(BOUND_IP, chain.addr);
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    let refusal = broker(&net, &pki)
        .fetch(call("https://api.example.com/r/0", &hosts, &scope))
        .await
        .err()
        .unwrap();
    assert_eq!(refusal.code, Code::HostRedirectLimit);
    assert_eq!(chain.connections(), 6);
    let fetched = broker(&net, &pki)
        .fetch(call("https://api.example.com/r/1", &hosts, &scope))
        .await
        .unwrap();
    assert_eq!(fetched.status, 200);
    assert_eq!(
        fetched.body.collect().await.unwrap(),
        Bytes::from_static(b"end")
    );
}

#[tokio::test]
async fn a_hop_outside_the_scope_is_refused_before_it_is_sent() {
    let (net, pki, bound, _other) = world(redirect(302, "/admin/delete")).await;
    let hosts = binding(&["api.example.com"]);
    let scope = Scope {
        path_prefixes: vec!["/v1".into()],
        ..Scope::default()
    };
    let refusal = broker(&net, &pki)
        .fetch(call("https://api.example.com/v1/items", &hosts, &scope))
        .await
        .err()
        .unwrap();
    assert_eq!(refusal.code, Code::HostPathNotAllowed);
    assert_eq!(bound.requests().len(), 1);
}

#[tokio::test]
async fn an_approved_post_answered_307_is_not_re_sent() {
    let (net, pki, bound, _other) = world(redirect(307, "/v1/other")).await;
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    let mut request = call("https://api.example.com/v1/items", &hosts, &scope);
    request.method = Method::POST;
    request.body = Bytes::from_static(b"signed");
    request.approval = true;
    let fetched = broker(&net, &pki).fetch(request).await.unwrap();
    assert_eq!(fetched.status, 307);
    assert_eq!(bound.requests().len(), 1);
}

#[tokio::test]
async fn a_gated_write_is_not_re_sent_but_a_gated_read_follows() {
    let (net, pki, bound, _other) = world(redirect(302, "/v1/next")).await;
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    let mut write = call("https://api.example.com/v1/items", &hosts, &scope);
    (write.method, write.gate_matched) = (Method::DELETE, true);
    assert_eq!(broker(&net, &pki).fetch(write).await.unwrap().status, 302);
    assert_eq!(bound.requests().len(), 1);
    let mut read = call("https://api.example.com/v1/items", &hosts, &scope);
    read.gate_matched = true;
    let refusal = broker(&net, &pki).fetch(read).await.err().unwrap();
    // The read follows, and the same server keeps redirecting until the limit.
    assert_eq!(refusal.code, Code::HostRedirectLimit);
}

#[tokio::test]
async fn a_redirect_to_plain_http_is_refused() {
    let (net, pki, _bound, other) = world(redirect(301, "http://api.example.com/v1")).await;
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    let refusal = broker(&net, &pki)
        .fetch(call("https://api.example.com/v1", &hosts, &scope))
        .await
        .err()
        .unwrap();
    assert_eq!(refusal.code, Code::HostScheme);
    assert_eq!(other.connections(), 0);
}

#[tokio::test]
async fn a_303_turns_a_post_into_a_get_without_its_body() {
    let pki = Pki::new();
    let server = Server::start(
        pki.server(&["api.example.com"], &[b"http/1.1"]),
        Arc::new(|request| match request.target.as_str() {
            "/start" => reply(303, &[("location", "/done")], b""),
            _ => reply(200, &[], b"ok"),
        }),
    )
    .await;
    let net = Arc::new(Net::default());
    net.answer("api.example.com", &[&[BOUND_IP]])
        .route(BOUND_IP, server.addr);
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    let mut request = call("https://api.example.com/start", &hosts, &scope);
    (request.method, request.body) = (Method::POST, Bytes::from_static(b"form=1"));
    assert_eq!(broker(&net, &pki).fetch(request).await.unwrap().status, 200);
    let seen = server.requests();
    assert_eq!((seen[1].method.as_str(), seen[1].body.len()), ("GET", 0));
    assert_eq!(seen[0].body, b"form=1");
}

#[tokio::test]
async fn a_308_keeps_method_and_body_unless_the_body_is_too_large_to_replay() {
    let pki = Pki::new();
    let server = Server::start(
        pki.server(&["api.example.com"], &[b"http/1.1"]),
        Arc::new(|request| match request.target.as_str() {
            "/start" => reply(308, &[("location", "/moved")], b""),
            _ => reply(200, &[], b"ok"),
        }),
    )
    .await;
    let net = Arc::new(Net::default());
    net.answer("api.example.com", &[&[BOUND_IP]])
        .route(BOUND_IP, server.addr);
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    let mut small = call("https://api.example.com/start", &hosts, &scope);
    (small.method, small.body) = (Method::PUT, Bytes::from_static(b"doc"));
    assert_eq!(broker(&net, &pki).fetch(small).await.unwrap().status, 200);
    assert_eq!(
        (
            server.requests()[1].method.as_str(),
            server.requests()[1].body.as_slice()
        ),
        ("PUT", &b"doc"[..])
    );
    let mut large = call("https://api.example.com/start", &hosts, &scope);
    (large.method, large.body) = (Method::PUT, Bytes::from(vec![b'x'; 1024 * 1024 + 1]));
    assert_eq!(broker(&net, &pki).fetch(large).await.unwrap().status, 308);
    assert_eq!(server.requests().len(), 3);
}
