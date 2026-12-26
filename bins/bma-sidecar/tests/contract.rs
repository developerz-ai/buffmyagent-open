//! `proto/sidecar.v1.openapi.json` and the router agree: every documented route is served and
//! answers as documented, nothing undocumented is served, and metrics carry no tenant data. The
//! bearer is `tests/bearer.rs`, the refusals of what is not built yet `tests/refusals.rs`, the
//! SQL routes' bodies `tests/sql_routes.rs`.

// Test helpers outside `#[test]` functions panic on a broken fixture, as the tests do.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::BTreeSet;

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
            body["request"] = json!({ "dialect": "postgres" });
            body["connection"]["kind"] = json!("sql");
            body
        }
        "/v1/evict" => json!({ "org": ORG, "item_ids": [ITEM] }),
        "/v1/exec/batch" => json!({
            "v": 1, "id": "01JDZ8Y4W6T3V5Q2N7K9B00001", "org": ORG, "project": PROJECT,
            "steps": [{ "id": "a", "exec": exec_request(7, "https://api.example.com/x") }]
        }),
        "/v1/cancel" => json!({ "org": ORG, "grant": ITEM }),
        "/v1/drain" => json!({ "org": ORG, "item_ids": [ITEM] }),
        "/v1/vault/seal" => json!({
            "org": ORG, "secret": ITEM, "version": 1, "key_id": "entry-1", "entry": "AAAA"
        }),
        "/v1/vault/activate" => json!({
            "org": ORG, "secret": ITEM, "version": 1, "dk_id": "00".repeat(16),
            "envelope": "AAAA", "expected": null
        }),
        "/v1/vault/abandon" => json!({
            "org": ORG, "secret": ITEM, "version": 1, "dk_id": "00".repeat(16)
        }),
        "/v1/vault/destroy" => json!({ "org": ORG, "secrets": [ITEM] }),
        "/v1/vault/rotate-org" | "/v1/vault/sweep" => json!({ "org": ORG }),
        "/v1/vault/regate" => json!({
            "org": ORG, "secret": ITEM, "version": 1, "envelope": "AAAA", "statement": "AAAA"
        }),
        "/v1/vault/display" => json!({
            "org": ORG, "secret": ITEM, "version": 1, "display_sealed": "AAAA"
        }),
        "/v1/vault/test" => json!({ "call": exec_request(8, "https://api.example.com/x") }),
        "/v1/vault/release" => json!({
            "org": ORG, "secret": ITEM, "version": 1, "envelope": "AAAA",
            "device_public_key": "AAAA", "call_id": "call-1"
        }),
        _ => json!({}),
    }
}

/// A well-formed request of a documented route, with `token`.
fn good_request(method: &http::Method, path: &str, token: Option<&str>) -> Request<Body> {
    if *method != http::Method::GET {
        return post(path, token, good_body(path).to_string());
    }
    let uri = match path {
        "/v1/vault/active" => format!("{path}?org={ORG}&secret={ITEM}"),
        _ => path.to_owned(),
    };
    let mut builder = Request::get(uri);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    builder.body(Body::empty()).unwrap()
}

#[tokio::test]
async fn every_documented_route_answers_as_documented() {
    let (state, router, _) = lone();
    for (method, path, _) in ROUTES {
        let listed = statuses(method.as_str(), path);
        let (status, body) = call(&router, good_request(method, path, Some(TOKEN))).await;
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
            "/v1/exec/batch" => {
                let body = as_json(&body);
                assert_eq!(body["status"], "ok", "{body}");
                assert_eq!(body["steps"][0]["id"], "a");
                assert_eq!(body["steps"][0]["outcome"], "done");
            }
            "/v1/cancel" => assert_eq!(as_json(&body), json!({ "cancelled": 0 })),
            "/v1/drain" => assert_eq!(as_json(&body), json!({ "in_use": 0, "stopped": 0 })),
            "/v1/classify/sql" => {
                let body = as_json(&body);
                for key in [
                    "class",
                    "statement",
                    "objects",
                    "unbounded",
                    "calls_functions",
                    "removes",
                    "removes_unseen",
                ] {
                    assert!(body.get(key).is_some(), "classify: {key}");
                }
            }
            "/v1/probe/sql" | "/v1/oauth/exchange" | "/v1/oauth/refresh" | "/v1/oauth/forget" => {
                let body = as_json(&body);
                for key in ["status", "code", "cause", "result"] {
                    assert!(body.get(key).is_some(), "{path}: {key}");
                }
            }
            // No key service on this replica: every vault route says so, as an outcome.
            vault if vault == "/v1/key" || vault.starts_with("/v1/vault/") => {
                let body = as_json(&body);
                assert_eq!(
                    body["code"], "X_SECRET_SOURCE_UNAVAILABLE",
                    "{path}: {body}"
                );
                assert_eq!(body["status"], "error", "{path}");
                assert!(body["result"].is_null(), "{path}");
            }
            _ => {}
        }
        if path.starts_with("/v1/") {
            for (token, case) in [(None, "no bearer"), (Some("wrong"), "wrong bearer")] {
                let (status, body) = call(&router, good_request(method, path, token)).await;
                assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}: {case}");
                assert!(listed.contains(&401));
                assert_eq!(
                    as_json(&body),
                    json!({ "code": "X_BROKER_UNAUTHORIZED", "cause": "bearer" })
                );
            }
            let malformed = match (method.as_str(), *path) {
                ("GET", "/v1/vault/active") => {
                    let bad = format!("{path}?org={ORG}&secret={ITEM}&more=1");
                    good_request(method, &bad, Some(TOKEN))
                }
                // A GET without input has no malformed form.
                ("GET", _) => continue,
                _ => post(path, Some(TOKEN), "{not json"),
            };
            let (status, body) = call(&router, malformed).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: malformed");
            assert!(listed.contains(&400));
            assert_eq!(as_json(&body)["code"], "X_BROKER_REQUEST_INVALID");
        }
    }
    state.drain();
    for (method, path, _) in ROUTES.iter().filter(|(_, p, _)| *p != "/healthz") {
        let (status, body) = call(&router, good_request(method, path, Some(TOKEN))).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: draining");
        assert!(statuses(method.as_str(), path).contains(&503));
        assert_eq!(as_json(&body)["code"], "X_BROKER_DRAINING");
    }
}

#[tokio::test]
async fn nothing_undocumented_is_served() {
    let (_, router, _) = lone();
    for path in [
        "/v1/vault",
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
async fn an_exec_of_another_version_is_an_unsupported_result() {
    let (_, router, _) = lone();
    let mut body = exec_request(3, "https://api.example.com/x");
    body["v"] = json!(2);
    let (status, answer) = call(&router, post("/v1/exec", Some(TOKEN), body.to_string())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(as_json(&answer)["code"], "X_HELPER_UNSUPPORTED");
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
