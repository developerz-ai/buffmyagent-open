//! How a gate is told of a statement that removes (`src/sql/facts.rs`). Nothing is dialed.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod sql_support;

use std::sync::{Arc, Mutex};

use bma_broker::{Profile, Refusal};
use bma_exec::{GateCheck, GateInput, GateOutcome};
use bma_types::Code;
use serde_json::json;
use sql_support::{Login, Script, gated, request, run};

/// Keeps the class each call is gated as, and lets none pass: nothing is dialed.
#[derive(Default)]
struct Told(Mutex<Vec<String>>);

impl GateCheck for Told {
    fn check(&self, input: &GateInput<'_>) -> Result<GateOutcome, Refusal> {
        let class = input.sql_class.unwrap_or_default().to_owned();
        self.0.lock().unwrap().push(class);
        Err(Code::HelperApprovalRefused.into())
    }
}

#[tokio::test]
async fn what_removes_is_gated_as_what_removes() {
    let told = Arc::new(Told::default());
    let on = gated(
        Profile::Helper { local_marked: true },
        Arc::new(Script::default()),
        told.clone(),
    );
    let login = Login {
        host: "127.0.0.1",
        port: 5432,
        database: "app",
        user: "agent",
    };
    let table = json!({ "schema": "public", "table": "t", "how": "deleted" });
    for (sql, removes) in [
        ("INSERT INTO t VALUES (1)", None),
        (
            "INSERT INTO t VALUES (1)",
            Some(json!({ "tables": [table] })),
        ),
        ("CREATE TABLE u (n int)", Some(json!({ "unseen": true }))),
        // It says itself that it removes.
        ("DELETE FROM t WHERE n = 1", None),
        (
            "CREATE TABLE u AS WITH d AS (DELETE FROM t WHERE n = 1 RETURNING n) SELECT n FROM d",
            None,
        ),
        ("SELECT 1", None),
    ] {
        let mut call = request("postgres", "write", &login, sql, json!([]), json!({}));
        if let Some(removes) = removes {
            call["request"]["removes"] = removes;
        }
        run(&on, &call).await;
    }
    let gates = told.0.lock().unwrap().clone();
    assert_eq!(
        gates,
        [
            "write",
            "destructive",
            "destructive",
            "destructive",
            "destructive",
            "read"
        ]
    );
}
