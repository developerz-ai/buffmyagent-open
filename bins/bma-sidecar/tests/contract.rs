//! `proto/sidecar.v1.openapi.json` and the router agree: every documented route is served and
//! answers as documented, nothing undocumented is served, and metrics carry no tenant data. The
//! bearer is `tests/bearer.rs`, the refusals of what is not built yet `tests/refusals.rs`.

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
async fn an_exec_of_another_version_is_an_unsupported_result() {
    let (_, router, _) = lone();
    let mut body = exec_request(3, "https://api.example.com/x");
    body["v"] = json!(2);
    let (status, answer) = call(&router, post("/v1/exec", Some(TOKEN), body.to_string())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(as_json(&answer)["code"], "X_HELPER_UNSUPPORTED");
}

#[tokio::test]
async fn probe_sql_reaches_the_probe_with_its_dialect() {
    let (_, router, _) = lone();
    for (n, dialect) in [(20, "postgres"), (21, "mysql")] {
        let mut body = exec_request(n, "https://api.example.com/x");
        body["connection"]["kind"] = json!("sql");
        body["request"] = json!({ "dialect": dialect });
        let (status, answer) = call(
            &router,
            post("/v1/probe/sql", Some(TOKEN), body.to_string()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{dialect}");
        // Past the dialect: a probe without a secret is refused by `sql::probe` for that.
        let answer = as_json(&answer);
        assert_eq!(answer["code"], "X_SECRET_NOT_FOUND", "{dialect}: {answer}");
        assert_eq!(answer["cause"], "sql needs a secret", "{dialect}");
    }
}

#[tokio::test]
async fn probe_sql_takes_only_a_dialect_in_request() {
    let (_, router, _) = lone();
    for request in [
        None,
        Some(json!({})),
        Some(json!({ "dialect": "oracle" })),
        Some(json!({ "dialect": "postgres", "sql": "SELECT 1" })),
        Some(json!("postgres")),
    ] {
        let mut body = good_body("/v1/probe/sql");
        match &request {
            Some(value) => body["request"] = value.clone(),
            None => {
                body.as_object_mut().unwrap().remove("request");
            }
        }
        let (status, answer) = call(
            &router,
            post("/v1/probe/sql", Some(TOKEN), body.to_string()),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{request:?}");
        assert_eq!(
            as_json(&answer),
            json!({ "code": "X_BROKER_REQUEST_INVALID", "cause": "request" }),
            "{request:?}"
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
