//! Using a managed secret the way an agent's call does: a bound upstream that records what it
//! receives, and one `POST /v1/exec` through an envelope, every answer scanned for the value.

// Test support compiled as a library module: it panics on a broken fixture, as a test does.
#![allow(clippy::expect_used, clippy::panic)]

use bma_sidecar::testing::{BOUND_IP, Recorded, Server, Sidecar, TwoReplicas, managed_exec, reply};
use bma_vault::managed::ManagedAddress;
use serde_json::Value;

use crate::canary::assert_absent;

/// The host every managed secret of the family is bound to.
pub const API_HOST: &str = "api.example.com";
/// A read on it.
pub const API_URL: &str = "https://api.example.com/v1/items";

fn ok(_: &Recorded) -> Vec<Vec<u8>> {
    reply(200, &[("content-type", "text/plain")], b"ok")
}

/// The bound host's server: answers 200 to anything and records it.
pub async fn bound_api(two: &TwoReplicas) -> Server {
    two.upstream(API_HOST, BOUND_IP, ok).await
}

/// One `GET` of [`API_URL`] through the envelope at `at` on `on`, call number `n`: the
/// `ExecResult`. The answer is scanned for `value` in every encoding first.
pub async fn use_secret(
    two: &TwoReplicas,
    on: &Sidecar,
    n: u64,
    at: ManagedAddress,
    envelope: &[u8],
    value: &[u8],
) -> Value {
    let call = managed_exec(n, two.now(), at, envelope, "GET", API_URL);
    let result = on.exec(&call).await;
    assert_absent(result.to_string().as_bytes(), value);
    result
}

/// How many requests `server` received so far, every one of them with `value` as its bearer: that a
/// request arrived says nothing about the credential.
///
/// # Panics
///
/// When one of them carries another credential, or none.
#[must_use]
pub fn carried(server: &Server, value: &[u8]) -> usize {
    let bearer = format!("Bearer {}", String::from_utf8_lossy(value));
    let requests = server.requests();
    for request in &requests {
        let sent = request.header("authorization");
        assert_eq!(sent, Some(bearer.as_str()), "{}", request.target);
    }
    requests.len()
}

/// `Ok` when the call ran, else its refusal's code.
///
/// # Errors
///
/// The refusal's code.
pub fn outcome(result: &Value) -> Result<(), String> {
    match result["status"].as_str() {
        Some("ok") => Ok(()),
        _ => Err(result["code"].as_str().unwrap_or_default().to_owned()),
    }
}
