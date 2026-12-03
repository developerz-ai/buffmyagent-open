//! `proto/sidecar.v1.openapi.json` and the router agree: every documented route is served and
//! answers as documented, nothing undocumented is served, a wrong bearer is refused in constant
//! time, and a private-vault item is refused with `X_HELPER_REQUIRED` before any key is asked.

// Test helpers outside `#[test]` functions panic on a broken fixture, as the tests do.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use axum::body::Body;
use bma_sidecar::{ROUTES, metrics_router};
use common::*;
use http::{Request, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const DOC: &str = include_str!("../../../proto/sidecar.v1.openapi.json");
const DOC_SHA256: &str = include_str!("../../../proto/sidecar.v1.openapi.sha256");

fn doc() -> Value {
    serde_json::from_str(DOC).unwrap()
}

/// `(METHOD, path)` of every documented operation.
fn documented() -> BTreeSet<(String, String)> {
    let doc = doc();
    let mut found = BTreeSet::new();
    for (path, item) in doc["paths"].as_object().unwrap() {
        for method in item.as_object().unwrap().keys() {
            found.insert((method.to_uppercase(), path.clone()));
        }
    }
    found
}

/// The statuses the document lists for an operation.
fn statuses(method: &str, path: &str) -> BTreeSet<u16> {
    doc()["paths"][path][method.to_lowercase()]["responses"]
        .as_object()
        .unwrap()
        .keys()
        .map(|code| code.parse().unwrap())
        .collect()
}

#[test]
fn the_document_is_pinned_by_its_hash() {
    let hash = hex::encode(Sha256::digest(DOC.as_bytes()));
    assert_eq!(
        DOC_SHA256.trim(),
        hash,
        "rewrite proto/sidecar.v1.openapi.sha256"
    );
}

#[test]
fn the_router_serves_exactly_the_documented_routes() {
    let served: BTreeSet<(String, String)> = ROUTES
        .iter()
        .map(|(method, path, _)| (method.to_string(), (*path).to_owned()))
        .collect();
    assert_eq!(served, documented());
}

/// A body each route accepts.
fn good_body(path: &str) -> Value {
    match path {
        "/v1/exec" => exec_request(1, "https://api.example.com/x"),
        "/v1/handles/read" => json!({
            "handle": "h_00000000000000000000000000", "org": ORG, "project": PROJECT,
            "offset": 0, "len": 10
        }),
        "/v1/classify/sql" => json!({ "dialect": "postgres", "sql": "SELECT 1" }),
        "/v1/probe/sql" => {
            let mut body = exec_request(2, "https://api.example.com/x");
            body.as_object_mut().unwrap().remove("request");
            body["connection"]["kind"] = json!("sql");
            body
        }
        "/v1/evict" => json!({ "org": ORG, "item_ids": [ITEM] }),
        _ => json!({}),
    }
}

#[tokio::test]
async fn every_documented_route_answers_as_documented() {
    let (state, router, _) = lone();
    for (method, path, _) in ROUTES {
        let listed = statuses(method.as_str(), path);
        let request = if *method == http::Method::GET {
            Request::get(*path).body(Body::empty()).unwrap()
        } else {
            post(path, Some(TOKEN), good_body(path).to_string())
        };
        let (status, body) = call(&router, request).await;
        assert!(
            listed.contains(&status.as_u16()),
            "{path}: {status} not documented"
        );
        let expected = match *path {
            "/v1/handles/read" => StatusCode::NOT_FOUND,
            "/v1/evict" => StatusCode::NO_CONTENT,
            _ => StatusCode::OK,
        };
        assert_eq!(status, expected, "{path}");
        match *path {
            "/v1/exec" => assert!(
                ["ok", "refused", "error"].contains(&as_json(&body)["status"].as_str().unwrap())
            ),
            "/v1/handles/read" => assert_eq!(as_json(&body)["code"], "X_BROKER_HANDLE_NOT_FOUND"),
            "/v1/classify/sql" => {
                let body = as_json(&body);
                for key in ["class", "statement", "objects", "unbounded"] {
                    assert!(body.get(key).is_some(), "classify: {key}");
                }
            }
            "/v1/probe/sql" | "/v1/oauth/exchange" | "/v1/oauth/refresh" | "/v1/oauth/forget" => {
                let body = as_json(&body);
                for key in ["status", "code", "cause", "result"] {
                    assert!(body.get(key).is_some(), "{path}: {key}");
                }
            }
            _ => {}
        }
        if path.starts_with("/v1/") {
            for (token, case) in [(None, "no bearer"), (Some("wrong"), "wrong bearer")] {
                let (status, body) =
                    call(&router, post(path, token, good_body(path).to_string())).await;
                assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}: {case}");
                assert!(listed.contains(&401));
                assert_eq!(
                    as_json(&body),
                    json!({ "code": "X_BROKER_UNAUTHORIZED", "cause": "bearer" })
                );
            }
            let (status, body) = call(&router, post(path, Some(TOKEN), "{not json")).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: malformed");
            assert!(listed.contains(&400));
            assert_eq!(as_json(&body)["code"], "X_BROKER_REQUEST_INVALID");
        }
    }
    state.drain();
    for (method, path, _) in ROUTES.iter().filter(|(_, p, _)| *p != "/healthz") {
        let request = if *method == http::Method::GET {
            Request::get(*path).body(Body::empty()).unwrap()
        } else {
            post(path, Some(TOKEN), good_body(path).to_string())
        };
        let (status, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: draining");
        assert!(statuses(method.as_str(), path).contains(&503));
        assert_eq!(as_json(&body)["code"], "X_BROKER_DRAINING");
    }
}

#[tokio::test]
async fn nothing_undocumented_is_served() {
    let (_, router, _) = lone();
    for path in [
        "/v1/exec/batch",
        "/v1/key",
        "/v1/vault/seal",
        "/v1/vault/active",
        "/v1/watch/tick",
        "/v1/egress/health",
        "/v1/egress/pins",
        "/v1/proxyprov/call",
        "/metrics",
        "/",
    ] {
        let (status, body) = call(&router, post(path, Some(TOKEN), "{}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(as_json(&body)["code"], "X_BROKER_REQUEST_INVALID");
    }
    let (status, _) = call(
        &router,
        Request::get("/v1/exec").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn a_body_over_40_mib_is_refused() {
    let (_, router, _) = lone();
    let body = vec![b' '; 40 * 1024 * 1024 + 1];
    let (status, answer) = call(&router, post("/v1/exec", Some(TOKEN), body)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        as_json(&answer),
        json!({ "code": "X_BROKER_BODY_TOO_LARGE", "cause": "over 40 MiB" })
    );
}

#[tokio::test]
async fn the_next_token_is_accepted_during_a_rotation() {
    let (_, router, _) = lone();
    let body = good_body("/v1/classify/sql").to_string();
    let (status, _) = call(&router, post("/v1/classify/sql", Some(NEXT), body)).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn an_exec_of_another_version_is_an_unsupported_result() {
    let (_, router, _) = lone();
    let mut body = exec_request(3, "https://api.example.com/x");
    body["v"] = json!(2);
    let (status, answer) = call(&router, post("/v1/exec", Some(TOKEN), body.to_string())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(as_json(&answer)["code"], "X_HELPER_UNSUPPORTED");
}

#[tokio::test]
async fn probe_sql_refuses_a_body_with_a_request() {
    let (_, router, _) = lone();
    let mut body = good_body("/v1/probe/sql");
    body["request"] = json!({});
    let (status, answer) = call(
        &router,
        post("/v1/probe/sql", Some(TOKEN), body.to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        as_json(&answer),
        json!({ "code": "X_BROKER_REQUEST_INVALID", "cause": "request" })
    );
}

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

fn median(mut samples: Vec<Duration>) -> Duration {
    samples.sort();
    samples[samples.len() / 2]
}

#[tokio::test]
async fn a_wrong_bearer_takes_as_long_whatever_its_length() {
    let (_, router, _) = lone();
    let same_length: String = "x".repeat(TOKEN.len());
    let near: String = format!("{}y", &TOKEN[..TOKEN.len() - 1]);
    let (mut long, mut short, mut close) = (Vec::new(), Vec::new(), Vec::new());
    for round in 0..1000 {
        for (token, samples) in [
            (same_length.as_str(), &mut long),
            ("x", &mut short),
            (near.as_str(), &mut close),
        ] {
            let request = post("/v1/classify/sql", Some(token), "{}");
            let started = Instant::now();
            let (status, _) = call(&router, request).await;
            samples.push(started.elapsed());
            assert_eq!(status, StatusCode::UNAUTHORIZED, "round {round}");
        }
    }
    let (long, short, close) = (median(long), median(short), median(close));
    // `AppTokens` compares fixed-size digests in constant time, so the medians differ only by
    // scheduling noise. The bound is generous so a busy CI runner does not fail it: it catches a
    // gross leak (a length check that answers early, a lookup that costs per byte), not
    // nanoseconds, which no in-process timing can see reliably.
    for (name, other) in [("short", short), ("one byte off", close)] {
        let (low, high) = (long.min(other), long.max(other));
        assert!(
            high <= low * 2 + Duration::from_micros(100),
            "median {long:?} for a wrong token of the right length, {other:?} for {name}"
        );
    }
}

#[tokio::test]
async fn metrics_carry_route_kind_and_code_only() {
    let (state, router, _) = lone();
    let body = exec_request(5, "https://api.example.com/x").to_string();
    call(&router, post("/v1/exec", Some(TOKEN), body)).await;
    call(&router, post("/v1/exec", Some("wrong"), "{}")).await;
    let (status, text) = call(
        &metrics_router(state),
        Request::get("/metrics").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains("route=\"exec\",kind=\"http\""), "{text}");
    assert!(text.contains("code=\"X_BROKER_UNAUTHORIZED\""), "{text}");
    assert!(text.contains("bma_sidecar_draining 0"));
    for leaked in [ORG, PROJECT, "api.example.com", TOKEN] {
        assert!(!text.contains(leaked), "{leaked} in metrics");
    }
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
