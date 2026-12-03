//! The broker never reads a proxy from the environment: it connects to the address it screened.
//!
//! The outer test runs this test binary again with `HTTPS_PROXY`, `HTTP_PROXY` and `ALL_PROXY`
//! pointing at a recording listener, and the inner test (ignored when run directly) makes a call
//! through the production `Direct` connector. The listener must see nothing.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::net::TcpListener as StdListener;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use bma_broker::{Binding, Broker, Direct, HostPattern, Profile, Scope};
use support::{Net, Pki, Server, call, reply};

#[test]
fn a_proxy_in_the_environment_sees_nothing() {
    let proxy = StdListener::bind("127.0.0.1:0").unwrap();
    proxy.set_nonblocking(true).unwrap();
    let url = format!("http://{}", proxy.local_addr().unwrap());
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "inner_call_with_proxy_env",
            "--test-threads=1",
        ])
        .env("HTTPS_PROXY", &url)
        .env("https_proxy", &url)
        .env("HTTP_PROXY", &url)
        .env("ALL_PROXY", &url)
        .output()
        .unwrap();
    let report = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "the inner call failed:\n{report}");
    // A renamed inner test would run nothing and still exit 0.
    assert!(
        report.contains("1 passed"),
        "the inner test did not run:\n{report}"
    );
    assert!(proxy.accept().is_err(), "the proxy saw a connection");
}

#[tokio::test]
#[ignore = "run by a_proxy_in_the_environment_sees_nothing, with the proxy variables set"]
async fn inner_call_with_proxy_env() {
    assert!(
        std::env::var("HTTPS_PROXY").is_ok(),
        "run through the outer test"
    );
    let pki = Pki::new();
    let server = Server::start(
        pki.server(&["api.example.com"], &[b"http/1.1"]),
        Arc::new(|_| reply(200, &[], b"direct")),
    )
    .await;
    let net = Arc::new(Net::default());
    net.answer("api.example.com", &[&["127.0.0.1"]]);
    let broker = Broker {
        resolver: net.clone(),
        connect: Arc::new(Direct),
        trust: pki.trust(),
        profile: Profile::Helper { local_marked: true },
    };
    let hosts = Binding::new(
        vec![HostPattern::parse("api.example.com").unwrap()],
        vec![server.addr.port()],
        true,
    );
    let scope = Scope::default();
    let url = format!("https://api.example.com:{}/", server.addr.port());
    let mut request = call(&url, &hosts, &scope);
    request.limits.deadline = Duration::from_secs(10);
    let fetched = broker.fetch(request).await.unwrap();
    assert_eq!(fetched.body.collect().await.unwrap().as_ref(), b"direct");
    assert_eq!(server.connections(), 1);
}
