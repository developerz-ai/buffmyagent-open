//! The production transport: `bma-broker` over TLS to the fake Google, bound to the four Google
//! hosts. The broker injects the bearer; a URL elsewhere never dials.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::Arc;

use bma_keysvc::gcp::{BrokerHttp, Http, HttpRequest};
use bma_keysvc::{KeyError, smoke};
use http::Method;
use support::pki::TlsGoogle;

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn smoke_passes_through_the_broker() {
    let rt = runtime();
    let google = TlsGoogle::start(&rt);
    let http = Arc::new(BrokerHttp::new(google.broker(), rt.handle().clone()).unwrap());
    let dir = tempfile::tempdir().unwrap();
    let (keys, _) = support::service(dir.path(), http);
    let report = smoke(&keys, "smoke/tls/").unwrap();
    assert!(report.passed(), "{report:?}");
    let seen = google.google.seen();
    assert_eq!(seen[0].host, "sts.googleapis.com");
    assert_eq!(seen[0].bearer, None);
    assert!(
        seen[1..]
            .iter()
            .all(|s| s.bearer.as_deref() == Some("access-1"))
    );
    assert!(seen.iter().any(|s| s.host == "storage.googleapis.com"));
    assert!(
        google
            .dialed
            .lock()
            .unwrap()
            .iter()
            .all(|a| a.port() == 443)
    );
}

#[test]
fn a_host_outside_the_four_is_never_dialed() {
    let rt = runtime();
    let google = TlsGoogle::start(&rt);
    let http = BrokerHttp::new(google.broker(), rt.handle().clone()).unwrap();
    for url in [
        "https://example.com/v1/token",
        "https://storage.googleapis.com:8443/x",
        "http://storage.googleapis.com/x",
        "https://evil.storage.googleapis.com.example.com/x",
        "not a url",
    ] {
        let request = HttpRequest {
            method: Method::GET,
            url: url.to_owned(),
            content_type: None,
            body: Vec::new(),
            bearer: None,
        };
        assert_eq!(http.send(request), Err(KeyError::Invalid), "{url}");
    }
    assert!(google.dialed.lock().unwrap().is_empty());
    assert!(google.google.seen().is_empty());
}

#[test]
fn a_method_outside_the_three_is_refused() {
    let rt = runtime();
    let google = TlsGoogle::start(&rt);
    let http = BrokerHttp::new(google.broker(), rt.handle().clone()).unwrap();
    let request = HttpRequest {
        method: Method::PUT,
        url: "https://storage.googleapis.com/x".to_owned(),
        content_type: None,
        body: Vec::new(),
        bearer: None,
    };
    assert_eq!(http.send(request), Err(KeyError::Invalid));
    assert!(google.google.seen().is_empty());
}
