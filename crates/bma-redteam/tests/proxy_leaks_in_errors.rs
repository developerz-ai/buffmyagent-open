//! A proxy that refuses with 407 and echoes the login it received in its headers and body:
//! the result says `X_HOST_PROXY_REFUSED` and nothing else. Neither the proxy login nor the
//! target credential is in the result, its `cause`, or any log line.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

#[path = "../../bma-exec/tests/exec_support/mod.rs"]
mod exec_support;

mod proxy_support;

use std::io::Write;
use std::sync::{Arc, Mutex};

use bma_broker::SafeFields;
use bma_redteam::proxies::{Behaviour, Protocol};
use bma_types::Code;
use proxy_support::{Ask, PROXY_CANARY, holds, leaks, profiles, world};
use tracing::Level;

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

#[tokio::test]
async fn proxy_a_407_that_echoes_the_login_leaks_nothing() {
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(Level::TRACE)
        .with_writer(move || writer.clone())
        .fmt_fields(SafeFields)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    for (name, profile) in profiles() {
        for (kind, protocol) in [
            ("http_connect", Protocol::Connect),
            ("socks5", Protocol::Socks5),
        ] {
            let world = world(&profile).await;
            let proxy = world.proxy(protocol, true, Behaviour::Refuse407).await;
            let result = world.run(&Ask::new(kind).message()).await;
            let at = format!("{name} {kind}");
            assert_eq!(
                result.code,
                Some(Code::HostProxyRefused),
                "{at}: {result:?}"
            );
            // The attack was real: the proxy holds the login it would echo.
            let seen = proxy.seen();
            assert!(
                holds(&seen, PROXY_CANARY) || holds(&seen, b"Proxy-Authorization: Basic"),
                "{at}"
            );
            let text = serde_json::to_vec(&result).unwrap();
            assert!(!leaks(&text), "{at}: {}", String::from_utf8_lossy(&text));
            assert!(
                !holds(&text, b"407"),
                "{at}: the proxy's answer is never returned"
            );
            assert!(world.target.sources().is_empty(), "{at}");
        }
    }
    let logs = captured.0.lock().unwrap().clone();
    assert!(!logs.is_empty(), "the subscriber recorded the calls");
    assert!(!leaks(&logs), "{}", String::from_utf8_lossy(&logs));
}
