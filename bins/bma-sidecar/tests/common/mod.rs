//! What the sidecar's tests share: parts over the broker's scripted network, the app state, an
//! `ExecRequest` builder and an in-process call.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::body::Body;
use bma_exec::{AllowAll, ApprovalStore, Executor, MemoryApprovals, MemoryHandles, Parts};
use bma_resolve::{ManagedKeys, SealedItem};
use bma_sidecar::{AppState, AppTokens, ManagedKeyring, SystemClock, router};
use bma_types::Code;
use bma_vault::ItemKey;
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

#[path = "../../../../crates/bma-broker/tests/support/mod.rs"]
pub mod support;

#[allow(unused_imports)]
pub use support::{BOUND_IP, Net, Pki, Server, reply};

/// The token every test app accepts.
pub const TOKEN: &str = "test-token-test-token-test-token-test";
/// The rotation token.
pub const NEXT: &str = "next-token-next-token-next-token-next";
pub const ORG: &str = "0b9f3a52-6c1d-4e0f-8a7b-1c2d3e4f5a6b";
pub const PROJECT: &str = "1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f";
pub const ITEM: &str = "2d3e4f5a-6b7c-4d8e-9f0a-1b2c3d4e5f60";

/// A key service that counts what it was asked and refuses everything.
#[derive(Default)]
pub struct CountingKeys(pub AtomicUsize);

impl ManagedKeys for CountingKeys {
    fn data_key(&self, _item: &SealedItem) -> Result<ItemKey, Code> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(Code::SecretDecryptFailed)
    }
}

/// One replica's parts over `net`, trusting `pki`.
pub fn parts(
    net: &Arc<Net>,
    pki: &Pki,
    keys: Arc<CountingKeys>,
    approvals: Arc<dyn ApprovalStore>,
    replica: &str,
) -> Parts {
    Parts {
        broker: support::broker(net, pki),
        keyring: Arc::new(ManagedKeyring::new(keys)),
        op: None,
        bw: None,
        clock: Arc::new(SystemClock),
        handles: Arc::new(MemoryHandles::new()),
        gate: Arc::new(AllowAll),
        approvals,
        replica: replica.to_owned(),
    }
}

/// A replica's state and router.
pub fn app(parts: Parts) -> (Arc<AppState>, Router) {
    let state = AppState::new(
        Executor::new(parts),
        AppTokens::new(TOKEN.as_bytes(), Some(NEXT.as_bytes())),
    );
    (state.clone(), router(state))
}

/// A replica on an empty network, with its key counter.
pub fn lone() -> (Arc<AppState>, Router, Arc<CountingKeys>) {
    let net = Arc::new(Net::default());
    let keys = Arc::new(CountingKeys::default());
    let parts = parts(
        &net,
        &Pki::new(),
        keys.clone(),
        Arc::new(MemoryApprovals::default()),
        "replica-a",
    );
    let (state, router) = app(parts);
    (state, router, keys)
}

/// Unix seconds now.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A request id unique to `n`: a ULID of digits.
pub fn ulid(n: u64) -> String {
    format!("01{n:024}")
}

/// 16 bytes, base64url without padding, unique to `n`.
pub fn nonce(n: u64) -> String {
    use base64::Engine;
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&n.to_be_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// A secretless `GET` of `url`, bound to `api.example.com`.
pub fn exec_request(n: u64, url: &str) -> Value {
    json!({
        "v": 1,
        "id": ulid(n),
        "org": ORG,
        "project": { "id": PROJECT, "ref": "acme/web" },
        "actor": {
            "person": null,
            "agent": "3e4f5a6b-7c8d-4e9f-8a1b-2c3d4e5f6a7b",
            "client": null,
            "run": null,
            "token_kind": "agent"
        },
        "connection": {
            "id": "4f5a6b7c-8d9e-4f0a-9b2c-3d4e5f6a7b8c",
            "kind": "http",
            "hosts": ["api.example.com"]
        },
        "request": { "method": "GET", "url": url },
        "nonce": nonce(n),
        "exp": now() + 300
    })
}

/// A `POST` of `body` to `path` with `token`.
pub fn post(path: &str, token: Option<&str>, body: impl Into<Body>) -> Request<Body> {
    let mut builder = Request::post(path).header("content-type", "application/json");
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    builder.body(body.into()).unwrap()
}

/// Sends `request` to `router` in process: the status and the body.
pub async fn call(router: &Router, request: Request<Body>) -> (StatusCode, Vec<u8>) {
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, body.to_vec())
}

/// The body as JSON.
pub fn as_json(body: &[u8]) -> Value {
    serde_json::from_slice(body).unwrap()
}
