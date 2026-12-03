//! A call with a canary secret, under a subscriber that records every event at `TRACE` from every
//! crate (the broker, hyper, h2, rustls, hickory): the canary is absent in every encoding.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::io::Write;
use std::sync::{Arc, Mutex};

use bma_broker::{Credential, Injection, Needles, SafeFields, Scope, SecretBytes, is_dropped};
use support::{BOUND_IP, Net, Pki, Server, binding, broker, call, reply};
use tracing::Level;

const CANARY: &[u8] = b"canary-log-secret-value";

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn subscriber(captured: &Captured) -> impl tracing::Subscriber + Send + Sync {
    let writer = captured.clone();
    tracing_subscriber::fmt()
        .with_max_level(Level::TRACE)
        .with_writer(move || writer.clone())
        .fmt_fields(SafeFields)
        .finish()
}

#[tokio::test]
async fn a_canary_secret_is_absent_from_every_log_line() {
    let captured = Captured::default();
    let _guard = tracing::subscriber::set_default(subscriber(&captured));

    let pki = Pki::new();
    let server = Server::start(
        pki.server(&["api.example.com"], &[b"http/1.1"]),
        Arc::new(|request| match request.target.as_str() {
            "/start" => reply(302, &[("location", "/v1/next?page=2")], b""),
            // Echo the credential, or the request line that carries it.
            _ => {
                let echo = request.header("authorization").unwrap_or(&request.target);
                reply(200, &[("x-request-id", echo)], echo.as_bytes())
            }
        }),
    )
    .await;
    let net = Arc::new(Net::default());
    net.answer("api.example.com", &[&[BOUND_IP]])
        .route(BOUND_IP, server.addr);
    let (secret, injection) = (SecretBytes::new(CANARY.to_vec()), Injection::Bearer);
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    let mut request = call("https://api.example.com/start", &hosts, &scope);
    request.credential = Some(Credential {
        injection: &injection,
        secret: &secret,
    });
    let fetched = broker(&net, &pki).fetch(request).await.unwrap();
    let body = fetched.body.collect().await.unwrap();
    assert_eq!(body.as_ref(), b"Bearer [redacted]");

    // Fields a careless line might add are dropped whatever their value.
    tracing::info!(
        token = "canary-log-secret-value",
        authorization = "x",
        db_password = "x",
        query = "x",
        host = "api.example.com",
        "probe"
    );

    // The same over HTTP/2, where h2 traces its frames.
    let h2 = support::h2_echo_server(&pki).await;
    let net = Arc::new(Net::default());
    net.answer("api.example.com", &[&[BOUND_IP]])
        .route(BOUND_IP, h2);
    let mut request = call("https://api.example.com/v1?page=2", &hosts, &scope);
    request.credential = Some(Credential {
        injection: &injection,
        secret: &secret,
    });
    let body = broker(&net, &pki)
        .fetch(request)
        .await
        .unwrap()
        .body
        .collect()
        .await
        .unwrap();
    assert_eq!(body.as_ref(), b"true api.example.com Bearer [redacted]");

    // A query injection puts the secret in the request line and in HTTP/2's `:path`.
    let query = Injection::Query { name: "key".into() };
    for h2 in [false, true] {
        let addr = if h2 {
            support::h2_echo_server(&pki).await
        } else {
            server.addr
        };
        let net = Arc::new(Net::default());
        net.answer("api.example.com", &[&[BOUND_IP]])
            .route(BOUND_IP, addr);
        let mut request = call("https://api.example.com/v1/next", &hosts, &scope);
        request.credential = Some(Credential {
            injection: &query,
            secret: &secret,
        });
        let fetched = broker(&net, &pki).fetch(request).await.unwrap();
        let body = fetched.body.collect().await.unwrap();
        assert!(!body.windows(CANARY.len()).any(|w| w == CANARY));
    }

    let log = captured.0.lock().unwrap().clone();
    assert!(!log.is_empty(), "the subscriber recorded nothing");
    let text = String::from_utf8_lossy(&log);
    assert!(
        text.contains("dialed") && text.contains("host=api.example.com"),
        "{text}"
    );
    let (needles, _) = Needles::build(&[&secret], &[]).unwrap();
    let (_, hits) = needles.scrub(&log);
    assert_eq!(hits, 0, "the canary reached the log:\n{text}");
    assert!(!text.contains("page=2"), "a URL query reached the log");
}

#[test]
fn credential_named_fields_are_dropped() {
    for name in [
        "authorization",
        "token",
        "access_token",
        "secret",
        "client_secret",
        "password",
        "cookie",
        "set_cookie",
        "query",
        "Authorization",
    ] {
        assert!(is_dropped(name), "{name}");
    }
    for name in [
        "host",
        "method",
        "status",
        "bytes",
        "code",
        "duration_ms",
        "message",
    ] {
        assert!(!is_dropped(name), "{name}");
    }
}
