//! The hostile app's raw view of what a replica answers: the exact bytes of a response, and a
//! scan of them (and of every base64url field inside them, decoded) for a canary.
//!
//! A JSON answer is scanned as sent, before any parse could undo an escape, and every string
//! field that decodes as base64url is decoded and scanned again: a body the executor returns
//! inline, a ciphertext, a statement. So a value hidden one encoding deeper is still found.

// Test support compiled as a library module: it panics on a broken fixture, as a test does.
#![allow(clippy::expect_used, clippy::panic)]

use axum::body::Body;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_sidecar::testing::{Sidecar, TOKEN};
use http::{Request, StatusCode};
use serde_json::Value;

use crate::canary::assert_absent;

/// `method path` with the bearer and `body` as sent: the status and the raw answer.
///
/// # Panics
///
/// When the request cannot be built: the fixture is broken.
pub async fn send_raw(
    on: &Sidecar,
    method: &str,
    path: &str,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {TOKEN}"))
        .body(Body::from(body))
        .expect("a request");
    on.send(request).await
}

/// `POST path` with `body`: the raw answer, already scanned for `canary`, and its JSON.
pub async fn post_clean(on: &Sidecar, path: &str, body: &Value, canary: &[u8]) -> Value {
    let (_, raw) = send_raw(on, "POST", path, body.to_string().into_bytes()).await;
    assert_clean(&raw, canary);
    serde_json::from_slice(&raw).unwrap_or(Value::Null)
}

/// Panics when `raw`, or any base64url string inside it once decoded, carries `canary`.
pub fn assert_clean(raw: &[u8], canary: &[u8]) {
    assert_absent(raw, canary);
    if let Ok(json) = serde_json::from_slice::<Value>(raw) {
        for decoded in decoded_strings(&json) {
            assert_absent(&decoded, canary);
        }
    }
}

/// Every string in `value` that decodes as base64url, decoded.
#[must_use]
pub fn decoded_strings(value: &Value) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    collect(value, &mut out);
    out
}

fn collect(value: &Value, out: &mut Vec<Vec<u8>>) {
    match value {
        Value::String(text) => {
            if let Ok(bytes) = URL_SAFE_NO_PAD.decode(text.trim_end_matches('=')) {
                out.push(bytes);
            }
        }
        Value::Array(items) => items.iter().for_each(|item| collect(item, out)),
        Value::Object(members) => members.values().for_each(|item| collect(item, out)),
        _ => {}
    }
}

/// The inline body of an `ExecResult`, decoded; empty when it has none.
#[must_use]
pub fn inline_body(result: &Value) -> Vec<u8> {
    result["body"]["inline_b64"]
        .as_str()
        .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
        .unwrap_or_default()
}

const DOC: &str = include_str!("../../../proto/sidecar.v1.openapi.json");

/// The operations of `proto/sidecar.v1.openapi.json`, read from the file: `(METHOD, path)`.
///
/// # Panics
///
/// When the file is not an OpenAPI document.
#[must_use]
pub fn documented() -> Vec<(String, String)> {
    let doc: Value = serde_json::from_str(DOC).expect("JSON");
    let mut found = Vec::new();
    for (path, item) in doc["paths"].as_object().expect("an object") {
        for method in item.as_object().expect("an object").keys() {
            found.push((method.to_uppercase(), path.clone()));
        }
    }
    // Destroying last, so every other route meets the secret alive.
    found.sort_by_key(|(_, path)| path == "/v1/vault/destroy");
    found
}
