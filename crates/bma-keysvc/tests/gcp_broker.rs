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
    let dir = tempfile::tempdir().unwrap();
    let config = support::config(dir.path());
    let http = Arc::new(BrokerHttp::new(google.broker(), rt.handle().clone(), &config).unwrap());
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
    let dir = tempfile::tempdir().unwrap();
    let config = support::config(dir.path());
    let http = BrokerHttp::new(google.broker(), rt.handle().clone(), &config).unwrap();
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
            body: Default::default(),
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
    let dir = tempfile::tempdir().unwrap();
    let config = support::config(dir.path());
    let http = BrokerHttp::new(google.broker(), rt.handle().clone(), &config).unwrap();
    let request = HttpRequest {
        method: Method::PUT,
        url: "https://storage.googleapis.com/x".to_owned(),
        content_type: None,
        body: Default::default(),
        bearer: None,
    };
    assert_eq!(http.send(request), Err(KeyError::Invalid));
    assert!(google.google.seen().is_empty());
}

#[test]
fn the_bearer_reaches_only_this_bucket_and_this_key() {
    let rt = runtime();
    let google = TlsGoogle::start(&rt);
    let dir = tempfile::tempdir().unwrap();
    let config = support::config(dir.path());
    let http = BrokerHttp::new(google.broker(), rt.handle().clone(), &config).unwrap();
    for (method, url) in [
        (
            Method::GET,
            "https://storage.googleapis.com/storage/v1/b/other/o/x",
        ),
        (
            Method::GET,
            "https://storage.googleapis.com/storage/v1/b/bucket2/o",
        ),
        (
            Method::POST,
            "https://storage.googleapis.com/upload/storage/v1/b/other/o",
        ),
        (
            Method::DELETE,
            "https://storage.googleapis.com/storage/v1/b",
        ),
        (
            Method::POST,
            "https://cloudkms.googleapis.com/v1/projects/p/locations/l/keyRings/r/cryptoKeys/other:decrypt",
        ),
        (
            Method::POST,
            "https://cloudkms.googleapis.com/v1/projects/p/locations/l/keyRings/r/cryptoKeys/k:asymmetricSign",
        ),
        (
            Method::POST,
            "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/x:generateAccessToken",
        ),
    ] {
        let request = HttpRequest {
            method,
            url: url.to_owned(),
            content_type: None,
            body: Default::default(),
            bearer: None,
        };
        assert_eq!(http.send(request), Err(KeyError::Invalid), "{url}");
    }
    assert!(google.dialed.lock().unwrap().is_empty());
    let mut bad = config.clone();
    bad.bucket = "..".into();
    assert!(matches!(
        BrokerHttp::new(google.broker(), rt.handle().clone(), &bad),
        Err(KeyError::Invalid)
    ));
}
