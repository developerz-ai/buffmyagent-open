//! The SQL routes' bodies: `/v1/probe/sql` takes exactly a dialect in `request` and reaches the
//! probe, and `/v1/classify/sql` answers the class a connection of its `mode` enforces.

// Test helpers outside `#[test]` functions panic on a broken fixture, as the tests do.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use http::StatusCode;
use serde_json::{Value, json};

/// A secretless probe of a sql connection, unique to `n`.
fn probe_body(n: u64) -> Value {
    let mut body = exec_request(n, "https://api.example.com/x");
    body["connection"]["kind"] = json!("sql");
    body["request"] = json!({ "dialect": "postgres" });
    body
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
        let mut body = probe_body(2);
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
async fn classify_answers_the_class_the_connection_mode_enforces() {
    let (_, router, _) = lone();
    // A function call the parser cannot see into: gated as unknown on a write connection, held by
    // the role and the read-only transaction on a read one.
    for (mode, class) in [
        (None, "unknown"),
        (Some("write"), "unknown"),
        (Some("read"), "read"),
    ] {
        let mut body = json!({ "dialect": "postgres", "sql": "SELECT evil()" });
        if let Some(mode) = mode {
            body["mode"] = json!(mode);
        }
        let (status, answer) = call(
            &router,
            post("/v1/classify/sql", Some(TOKEN), body.to_string()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{mode:?}");
        let answer = as_json(&answer);
        assert_eq!(answer["class"], class, "{mode:?}: {answer}");
        assert_eq!(answer["calls_functions"], true, "{mode:?}");
    }
    let body = json!({ "dialect": "postgres", "sql": "SELECT 1", "mode": "admin" });
    let (status, answer) = call(
        &router,
        post("/v1/classify/sql", Some(TOKEN), body.to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(as_json(&answer)["code"], "X_BROKER_REQUEST_INVALID");
}
