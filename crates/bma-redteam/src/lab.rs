//! [`Target::Sidecar`](crate::target::Target::Sidecar): the sidecar as `main.rs` wires it
//! (`bma_sidecar::wiring`, the production `serve` loop) on a loopback port, called over HTTP as
//! the app calls it. What a test replaces is only what production takes through a seam: the key
//! service (the file-backed fake behind `ManagedKeys`), the clock, the resolver and dialer (the
//! broker's scripted network, so `api.example.com` is a public address that routes to a
//! [`Peer`]) and the trust roots (a test authority). The profile is the cloud's.

// Test support compiled as a library module: it panics on a broken fixture, as a test does.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bma_sidecar::testing::{TOKEN, TwoReplicas, address, managed_item, plain};
use bma_vault::managed::{ManagedAddress, ManagedPlain};
use serde_json::Value;
use tokio::net::TcpListener;

use crate::loopback::{self, Answer};
use crate::servers::{Handler, Peer};

/// The org every lab secret belongs to, as [`address`] numbers it.
pub const ORG: u128 = 1;

/// The sidecar under test and its scripted network.
pub struct Lab {
    /// Two replicas over one key store; the lab serves replica `a`.
    pub two: TwoReplicas,
    /// Replica `a`'s contract port.
    pub addr: SocketAddr,
    /// Replica `a`'s metrics port.
    pub metrics: SocketAddr,
    answers: Mutex<Vec<Vec<u8>>>,
}

impl Lab {
    /// Starts the replicas and serves replica `a` on loopback until the test ends.
    pub async fn start() -> Self {
        let two = TwoReplicas::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let side = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (addr, metrics) = (listener.local_addr().unwrap(), side.local_addr().unwrap());
        let state = two.a.state.clone();
        tokio::spawn(async move {
            let never = std::future::pending::<()>();
            bma_sidecar::serve::serve(state, listener, side, never, Duration::from_secs(1)).await;
        });
        Self {
            two,
            addr,
            metrics,
            answers: Mutex::new(Vec::new()),
        }
    }

    /// A TLS peer for `host` at the public address `ip` of the scripted network.
    pub async fn peer(&self, host: &str, ip: &str, script: Handler) -> Peer {
        let config = self.two.pki.server(&[host, ip], &[b"http/1.1"]);
        let peer = Peer::start("127.0.0.1", Some(config), script)
            .await
            .unwrap();
        self.two.net.answer(host, &[&[ip]]).route(ip, peer.addr);
        peer
    }

    /// Seals `plain` as secret `n`, version 1, through replica `a`'s routes, and activates it:
    /// the address and the `items` entry the app would relay.
    pub async fn seal(&self, n: u128, plain: &ManagedPlain) -> (ManagedAddress, Value) {
        let at = address(ORG, n, 1);
        let sealed = self.two.seal_active(&self.two.a, at, plain).await;
        (at, managed_item(at, &sealed.envelope))
    }

    /// A bearer plaintext of `value` as a person enters it now, bound to `api.example.com:443`.
    #[must_use]
    pub fn plain(&self, value: &[u8]) -> ManagedPlain {
        plain(value, self.two.now())
    }

    /// `method path` on the contract port with the app's bearer. The raw answer is kept.
    pub async fn send(&self, method: &str, path: &str, body: &[u8]) -> Answer {
        let answer = loopback::send(self.addr, method, path, Some(TOKEN), body)
            .await
            .unwrap();
        self.answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(answer.raw.clone());
        answer
    }

    /// `POST /v1/exec`: the `ExecResult`, or `Null` when the answer was not JSON.
    pub async fn exec(&self, request: &Value) -> Value {
        let answer = self
            .send("POST", "/v1/exec", request.to_string().as_bytes())
            .await;
        serde_json::from_slice(&answer.body).unwrap_or(Value::Null)
    }

    /// Every raw answer the contract port gave, in order.
    #[must_use]
    pub fn answers(&self) -> Vec<Vec<u8>> {
        self.answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The metrics page as scraped now.
    pub async fn scrape(&self) -> Vec<u8> {
        loopback::send(self.metrics, "GET", "/metrics", None, b"")
            .await
            .unwrap()
            .raw
    }
}
