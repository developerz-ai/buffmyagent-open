//! TEST SUPPORT, behind the `testing` feature: two sidecar replicas in this process over one
//! fake key store, on the broker's scripted network and hostile TLS servers. For this crate's
//! tests and the red-team suite. Every value is made up.
//!
//! ```ignore
//! let two = TwoReplicas::new();
//! let upstream = two.upstream("api.example.com", BOUND_IP, |_| reply(200, &[], b"ok")).await;
//! let at = address(1, 7, 1);
//! let sealed = two.seal_active(&two.a, at, &plain(b"not-a-real-token-0001", two.now())).await;
//! let call = managed_exec(1, two.now(), at, &sealed.envelope, "GET", "https://api.example.com/x");
//! assert_eq!(two.b.exec(&call).await["status"], "ok");
//! ```
//!
//! The replicas are built by [`crate::wiring`], as `main.rs` builds them; only the clock (the
//! world's, moved by hand) and the network differ. `two.world` is `bma_managed::testing::World`
//! over the same key store: its own two vaults stand for further replicas a test drives directly.
// Test code compiled as a library module: it may panic on a broken fixture.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::missing_panics_doc
)]

mod calls;

// The broker's own test support, compiled here as it is written there: test code.
#[allow(clippy::new_without_default, clippy::must_use_candidate, missing_docs)]
#[path = "../../../crates/bma-broker/tests/support/mod.rs"]
pub mod support;

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_keysvc::fake::FakeKeyService;
use bma_managed::testing::{KEY_ID, Replica, TestClock, World};
use bma_managed::{ManagedVault, Sealed};
use bma_resolve::Clock;
use bma_vault::managed::{ManagedAddress, ManagedPlain};
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

pub use bma_managed::testing::{
    Approver, TestField, address, carry_statement, form, form_plain, gate_change, plain,
    sealed_fields,
};
pub use calls::{
    activate_body, context_of, exec_request, form_proof, managed_exec, managed_item, proof_of,
    request_proof, sealed_of, with_body,
};
pub use support::{BOUND_IP, Net, OTHER_IP, Pki, Recorded, Server, THIRD_IP, reply};

use crate::{AppState, AppTokens, Limits, router, wiring};

/// The bearer every test replica accepts.
pub const TOKEN: &str = "test-token-test-token-test-token-test";
/// The project of every call the builders make.
pub const PROJECT: &str = "1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f";
/// The agent of every call the builders make.
pub const AGENT: &str = "3e4f5a6b-7c8d-4e9f-8a1b-2c3d4e5f6a7b";
/// The connection of every call the builders make.
pub const CONNECTION: &str = "4f5a6b7c-8d9e-4f0a-9b2c-3d4e5f6a7b8c";

/// Base64url without padding.
#[must_use]
pub fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The world's clock as the executor reads it.
struct WorldClock(TestClock);

impl Clock for WorldClock {
    fn now(&self) -> u64 {
        self.0.now()
    }
}

/// One replica: the router a hostile app calls, and what is behind it.
pub struct Sidecar {
    /// The replica's name, as handles carry it.
    pub name: String,
    /// Its state.
    pub state: Arc<AppState>,
    /// Its contract router. Call it with [`Sidecar::send`], or directly.
    pub router: Router,
    /// Its vault: caches of its own, the key store shared.
    pub vault: Arc<ManagedVault>,
    /// Its handle on the fake key store: call counts and failure hooks belong to the handle.
    pub keys: Arc<FakeKeyService>,
}

impl Sidecar {
    /// Sends any request, as the app (or an attacker holding its bearer) could.
    pub async fn send(&self, request: Request<Body>) -> (StatusCode, Vec<u8>) {
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, body.to_vec())
    }

    /// `POST path` with the bearer: the status and the JSON answer.
    pub async fn post(&self, path: &str, body: &Value) -> (StatusCode, Value) {
        let request = Request::post(path)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {TOKEN}"))
            .body(Body::from(body.to_string()))
            .unwrap();
        let (status, bytes) = self.send(request).await;
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// `GET path` (with its query) with the bearer.
    pub async fn get(&self, path: &str) -> (StatusCode, Value) {
        let request = Request::get(path)
            .header("authorization", format!("Bearer {TOKEN}"))
            .body(Body::empty())
            .unwrap();
        let (status, bytes) = self.send(request).await;
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// `POST path`, answered 200: the outcome's `result` when `ok`, else its `code` as `Err`.
    pub async fn outcome(&self, path: &str, body: &Value) -> Result<Value, String> {
        let (status, answer) = self.post(path, body).await;
        assert_eq!(status, StatusCode::OK, "{path}: {answer}");
        match answer["status"].as_str() {
            Some("ok") => Ok(answer["result"].clone()),
            _ => Err(answer["code"].as_str().unwrap_or_default().to_owned()),
        }
    }

    /// `POST /v1/exec`: the `ExecResult`.
    pub async fn exec(&self, request: &Value) -> Value {
        let (status, answer) = self.post("/v1/exec", request).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        answer
    }
}

/// Two replicas over one key store, one scripted network and one test certificate authority.
pub struct TwoReplicas {
    /// The first replica.
    pub a: Sidecar,
    /// The second replica.
    pub b: Sidecar,
    /// The managed world behind both: the clock, the offline root, entries as a browser seals
    /// them, and two more vaults over the same store.
    pub world: World,
    /// The network both replicas dial through.
    pub net: Arc<Net>,
    /// The authority both replicas trust.
    pub pki: Pki,
    _dir: tempfile::TempDir,
}

impl Default for TwoReplicas {
    fn default() -> Self {
        Self::new()
    }
}

impl TwoReplicas {
    /// Two replicas named `replica-a` and `replica-b`, with the sidecar's vault limits.
    #[must_use]
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let world = World::with_limits(dir.path(), wiring::vault_limits());
        let (net, pki) = (Arc::new(Net::default()), Pki::new());
        let a = replica(&world, &net, &pki, "replica-a");
        let b = replica(&world, &net, &pki, "replica-b");
        Self {
            a,
            b,
            world,
            net,
            pki,
            _dir: dir,
        }
    }

    /// One more replica with nothing in memory: a restart, or a third pod.
    #[must_use]
    pub fn replica(&self, name: &str) -> Sidecar {
        replica(&self.world, &self.net, &self.pki, name)
    }

    /// Now, on the clock every replica and the key store read. Move it with
    /// `two.world.clock.advance(secs)`.
    #[must_use]
    pub fn now(&self) -> u64 {
        self.world.clock.now()
    }

    /// A TLS server for `host` at `ip` on the scripted network, answering with `handler`.
    pub async fn upstream(
        &self,
        host: &str,
        ip: &str,
        handler: impl Fn(&Recorded) -> Vec<Vec<u8>> + Send + Sync + 'static,
    ) -> Server {
        let server =
            Server::start(self.pki.server(&[host], &[b"http/1.1"]), Arc::new(handler)).await;
        self.net.answer(host, &[&[ip]]).route(ip, server.addr);
        server
    }

    /// The body of `POST /v1/vault/seal` for `plain` at `address`, sealed as a browser seals it.
    #[must_use]
    pub fn seal_body(&self, address: ManagedAddress, plain: &ManagedPlain) -> Value {
        json!({
            "org": address.org, "secret": address.secret, "version": address.version,
            "key_id": KEY_ID, "entry": b64(&self.world.entry(address, plain)),
        })
    }

    /// Seals through `on`'s route. Not activated.
    pub async fn seal(
        &self,
        on: &Sidecar,
        address: ManagedAddress,
        plain: &ManagedPlain,
    ) -> Sealed {
        let body = self.seal_body(address, plain);
        let sealed = on.outcome("/v1/vault/seal", &body).await.unwrap();
        calls::sealed_of(&sealed)
    }

    /// Seals and activates through `on`'s routes: steps 1 and 4 as the app runs them.
    pub async fn seal_active(
        &self,
        on: &Sidecar,
        address: ManagedAddress,
        plain: &ManagedPlain,
    ) -> Sealed {
        let sealed = self.seal(on, address, plain).await;
        let body = calls::activate_body(address, &sealed);
        let answer = on.outcome("/v1/vault/activate", &body).await.unwrap();
        assert_eq!(answer["active"], true, "{answer}");
        sealed
    }
}

fn replica(world: &World, net: &Arc<Net>, pki: &Pki, name: &str) -> Sidecar {
    let Replica { vault, keys } = world.cold_replica();
    let vault = Arc::new(vault);
    let mut parts = wiring::parts(
        support::broker(net, pki),
        None,
        name.to_owned(),
        Some(vault.clone()),
    );
    let clock: Arc<dyn Clock + Send + Sync> = Arc::new(WorldClock(world.clock.clone()));
    parts.gate = Arc::new(crate::gate::SignedGate::new(clock.clone()));
    parts.clock = clock;
    let exec = wiring::executor(parts, Some(vault.clone()));
    let tokens = AppTokens::new(TOKEN.as_bytes(), None);
    let state = AppState::with_vault(exec, tokens, Limits::default(), Some(vault.clone()));
    Sidecar {
        name: name.to_owned(),
        router: router(state.clone()),
        state,
        vault,
        keys,
    }
}
