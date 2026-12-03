//! What this build refuses because its piece is not built yet: a private-vault item is
//! `X_HELPER_REQUIRED` before any key is asked, OAuth is `X_HELPER_UNSUPPORTED` while no token
//! vault is attached, and, on the production wiring, an approval is `X_HELPER_UNSUPPORTED` with
//! nothing dialed until slice 25's shared approval store exists.

// Test helpers outside `#[test]` functions panic on a broken fixture, as the tests do.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use bma_sidecar::wiring;
use common::*;
use http::StatusCode;
use serde_json::json;

#[tokio::test]
async fn a_private_vault_item_is_helper_required_and_nothing_is_opened() {
    use base64::Engine;
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let (_, router, keys) = lone();
    let mut body = exec_request(4, "https://api.example.com/x");
    body["connection"]["secret"] = json!({ "reference": "bma://key", "item": ITEM });
    body["items"] = json!([{
        "item_id": ITEM, "version": 1, "vault": "private",
        "ciphertext": b64(b"sealed"), "signer": b64(&[4u8; 65]), "signature": b64(b"sig")
    }]);
    let (status, answer) = call(&router, post("/v1/exec", Some(TOKEN), body.to_string())).await;
    assert_eq!(status, StatusCode::OK);
    let answer = as_json(&answer);
    assert_eq!(answer["code"], "X_HELPER_REQUIRED", "{answer}");
    assert_eq!(answer["status"], "refused");
    assert_eq!(
        keys.0.load(Ordering::SeqCst),
        0,
        "the key service was asked"
    );
    assert!(answer["http"].is_null() && answer["body"].is_null());
}

#[tokio::test]
async fn oauth_answers_unsupported_while_no_token_vault_is_attached() {
    let (_, router, _) = lone();
    for path in [
        "/v1/oauth/exchange",
        "/v1/oauth/refresh",
        "/v1/oauth/forget",
    ] {
        let (status, answer) = call(&router, post(path, Some(TOKEN), "{}")).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        let answer = as_json(&answer);
        assert_eq!(answer["code"], "X_HELPER_UNSUPPORTED", "{path}: {answer}");
        assert_eq!(answer["status"], "refused");
        assert!(answer["result"].is_null());
    }
}

#[tokio::test]
async fn the_production_wiring_refuses_an_approval_and_dials_nothing() {
    let pki = Pki::new();
    let upstream = Server::start(
        pki.server(&["api.example.com"], &[b"http/1.1"]),
        Arc::new(|_: &support::Recorded| reply(200, &[("content-type", "text/plain")], b"hi")),
    )
    .await;
    let net = Arc::new(Net::default());
    net.answer("api.example.com", &[&[BOUND_IP]])
        .route(BOUND_IP, upstream.addr);
    // The constructor main.rs serves with.
    let parts = wiring::parts(support::broker(&net, &pki), None, "replica-a".to_owned());
    let (_, router) = app(parts);
    let mut body = exec_request(6, "https://api.example.com/x");
    body["approval"] = json!({ "proof": "opaque" });
    let (status, answer) = call(&router, post("/v1/exec", Some(TOKEN), body.to_string())).await;
    assert_eq!(status, StatusCode::OK);
    let answer = as_json(&answer);
    assert_eq!(answer["code"], "X_HELPER_UNSUPPORTED", "{answer}");
    assert_eq!(answer["status"], "refused");
    assert!(upstream.requests().is_empty(), "the call was sent");
    // The same wiring sends a call without an approval: the refusal is the approval's.
    let plain = exec_request(7, "https://api.example.com/x").to_string();
    let (_, answer) = call(&router, post("/v1/exec", Some(TOKEN), plain)).await;
    assert_eq!(as_json(&answer)["status"], "ok");
    assert_eq!(upstream.requests().len(), 1);
}
