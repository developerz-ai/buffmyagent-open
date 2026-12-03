//! Header rules: the caller's headers pass a deny list before injection, the upstream's pass an
//! allow list and the redactor. Injection writes the credential, never the caller.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::sync::Arc;

use bma_broker::{Injection, Warning};
use bma_types::Code;
use bytes::Bytes;
use support::{reply, run_with};

const SECRET: &str = "canary-header-secret";

#[tokio::test]
async fn a_reflected_credential_in_any_returned_header_is_scrubbed() {
    let reflect: support::Handler = Arc::new(|request| {
        let echo = request.header("authorization").unwrap().to_owned();
        let location = format!("https://api.example.com/items?t={}", &echo[7..]);
        reply(
            201,
            &[
                ("location", &location),
                ("link", &format!("<{location}>; rel=next")),
                ("etag", &format!("\"{}\"", &echo[7..])),
                ("x-request-id", &echo),
                ("x-ratelimit-remaining", "9"),
                ("set-cookie", "session=1"),
                ("www-authenticate", "Bearer"),
                ("server", "upstream"),
            ],
            b"",
        )
    });
    let (fetched, _) = run_with(
        reflect,
        Injection::Bearer,
        SECRET.as_bytes(),
        "https://api.example.com/",
        |_| {},
    )
    .await;
    let fetched = fetched.unwrap();
    let names: Vec<&str> = fetched.headers.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        [
            "location",
            "link",
            "etag",
            "x-request-id",
            "x-ratelimit-remaining",
            "content-type"
        ]
        .iter()
        .copied()
        .filter(|n| *n != "content-type")
        .collect::<Vec<_>>()
    );
    for (_, value) in &fetched.headers {
        assert!(!value.contains(SECRET), "{value}");
    }
    assert_eq!(fetched.headers[2].1, "\"[redacted]\"");
    assert_eq!(fetched.redactions(), 4);
}

#[tokio::test]
async fn a_four_byte_secret_echoed_in_the_body_is_scrubbed_with_a_warning() {
    let echo: support::Handler = Arc::new(|request| {
        reply(
            200,
            &[],
            request.header("authorization").unwrap().as_bytes(),
        )
    });
    let (fetched, _) = run_with(
        echo,
        Injection::Bearer,
        b"w0rd",
        "https://api.example.com/",
        |_| {},
    )
    .await;
    let fetched = fetched.unwrap();
    assert_eq!(fetched.warnings, [Warning::ShortSecret]);
    assert_eq!(
        fetched.body.collect().await.unwrap().as_ref(),
        b"Bearer [redacted]"
    );
}

#[tokio::test]
async fn the_callers_credentials_and_routing_headers_never_reach_the_wire() {
    let ok: support::Handler = Arc::new(|_| reply(200, &[], b""));
    let (fetched, server) = run_with(
        ok,
        Injection::Bearer,
        SECRET.as_bytes(),
        "https://api.example.com/",
        |request| {
            request.headers = [
                ("Authorization", "Bearer mine"),
                ("Host", "evil.example.net"),
                ("X-Forwarded-For", "10.0.0.1"),
                ("Cookie", "a=b"),
                ("Accept", "application/json"),
            ]
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect();
        },
    )
    .await;
    let fetched = fetched.unwrap();
    let seen = &server.requests()[0];
    assert_eq!(
        seen.header("authorization"),
        Some("Bearer canary-header-secret")
    );
    assert_eq!(seen.headers_named("authorization"), 1);
    assert_eq!(seen.header("host"), Some("api.example.com"));
    assert_eq!(seen.headers_named("host"), 1);
    assert_eq!(seen.header("x-forwarded-for"), None);
    assert_eq!(seen.header("cookie"), None);
    assert_eq!(seen.header("accept"), Some("application/json"));
    let dropped: Vec<&Warning> = fetched.warnings.iter().collect();
    assert_eq!(dropped.len(), 4);
    assert!(dropped.contains(&&Warning::HeaderDropped {
        header: "host".into()
    }));
}

#[tokio::test]
async fn a_repeated_header_is_refused_and_names_the_header() {
    let ok: support::Handler = Arc::new(|_| reply(200, &[], b""));
    let (fetched, server) = run_with(
        ok,
        Injection::Bearer,
        SECRET.as_bytes(),
        "https://api.example.com/",
        |request| {
            request.headers = vec![("accept".into(), "a".into()), ("Accept".into(), "b".into())];
        },
    )
    .await;
    let refusal = fetched.err().unwrap();
    assert_eq!(refusal.code, Code::HostUrlInvalid);
    assert_eq!(refusal.meta, [("header", "accept".to_owned())]);
    assert_eq!(server.connections(), 0);
}

#[tokio::test]
async fn a_request_body_over_its_limit_is_refused_before_a_dial() {
    let ok: support::Handler = Arc::new(|_| reply(200, &[], b""));
    let (fetched, server) = run_with(
        ok,
        Injection::Bearer,
        SECRET.as_bytes(),
        "https://api.example.com/",
        |request| {
            request.method = http::Method::POST;
            request.body = Bytes::from(vec![0u8; 2048]);
            request.limits.request_body_bytes = 1024;
        },
    )
    .await;
    let refusal = fetched.err().unwrap();
    assert_eq!(
        (refusal.code, refusal.meta),
        (
            Code::HostResponseTooLarge,
            vec![("side", "request".to_owned())]
        )
    );
    assert_eq!(server.connections(), 0);
}
