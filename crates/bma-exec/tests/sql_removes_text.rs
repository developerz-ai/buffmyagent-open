//! What a statement's own text says that it removes, on a real Postgres: that much is expected, table
//! by table, and hides nothing else (`src/sql/says.rs`). Skipped without `BMA_TEST_PG_ADMIN_URL`, but
//! for the gate's.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod sql_support;

use std::sync::{Arc, Mutex};

use bma_broker::{Profile, Refusal};
use bma_exec::{GateCheck, GateInput, GateOutcome};
use bma_types::Code;
use serde_json::json;
use sql_support::removes::{acts, call, runs, told, victims, world};
use sql_support::{Login, Script, admin, code, gated, helper, request, run};

#[tokio::test]
async fn a_text_that_deletes_hides_no_other_table() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let s = world(&mut db).await;
    db.exec(&format!("INSERT INTO {s}.sink VALUES (1)")).await;
    let on = helper();
    for sql in [
        "CREATE TEMP TABLE made AS WITH d AS (DELETE FROM sink WHERE false) SELECT n FROM v_delete",
        "WITH d AS (DELETE FROM sink WHERE false) INSERT INTO sink SELECT n FROM v_delete",
        "DELETE FROM sink WHERE n IN (SELECT n FROM v_delete)",
        "MERGE INTO sink USING v_delete v ON sink.n = v.n WHEN MATCHED THEN DELETE",
    ] {
        let result = runs(&db, &on, &s, sql).await;
        assert_eq!(code(&result), Some("X_SQL_REMOVES"), "{sql}: {result:?}");
        let named = told(&result.removed.unwrap());
        assert_eq!(named, ["child deleted 1", "victim deleted 3"], "{sql}");
        assert_eq!(victims(&mut db, &s).await, 3, "{sql}");
    }
}

#[tokio::test]
async fn rows_of_the_texts_own_table_are_expected_and_what_goes_with_them_is_not() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let s = world(&mut db).await;
    db.exec(&format!(
        "CREATE TABLE {s}.parts (n int) PARTITION BY LIST (n); \
         CREATE TABLE {s}.part1 PARTITION OF {s}.parts FOR VALUES IN (1); \
         INSERT INTO {s}.parts VALUES (1), (1); GRANT SELECT, DELETE ON {s}.parts TO {s}"
    ))
    .await;
    let on = helper();
    for sql in [
        "DELETE FROM parts WHERE n = 1",
        "WITH d AS (DELETE FROM mine WHERE n = 1 RETURNING n) INSERT INTO sink SELECT n FROM d",
        &format!("DELETE FROM {s}.\"mine\" AS m WHERE m.n = 2"),
    ] {
        let result = runs(&db, &on, &s, sql).await;
        assert_eq!(code(&result), None, "{sql}: {result:?}");
    }
    let sql = "DELETE FROM victim WHERE id = 1";
    let result = runs(&db, &on, &s, sql).await;
    assert_eq!(code(&result), Some("X_SQL_REMOVES"), "{result:?}");
    assert_eq!(told(&result.removed.unwrap()), ["child deleted 1"]);
    let child = json!({ "tables": [{ "schema": s, "table": "child", "how": "deleted" }] });
    let result = run(&on, &call(&db, &s, sql, Some(child))).await;
    assert_eq!(code(&result), None, "{result:?}");
    assert_eq!(victims(&mut db, &s).await, 2);
}

/// A name in the text is no yes: neither one it only reads, nor the same name in another schema.
#[tokio::test]
async fn a_table_the_text_only_names_is_not_expected() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let s = world(&mut db).await;
    db.exec(&format!(
        "CREATE SCHEMA {s}_old; CREATE TABLE {s}_old.made (n int); \
         INSERT INTO {s}_old.made VALUES (1); {}",
        acts(&s, "old", &format!("TRUNCATE {s}_old.made"))
    ))
    .await;
    let on = helper();
    let empty: &[&str] = &["child emptied", "victim emptied"];
    for (sql, expected) in [
        (
            "CREATE TEMP TABLE made AS WITH x AS (SELECT 1 FROM victim, child) SELECT n FROM v_empty",
            empty,
        ),
        (
            "CREATE TABLE made AS SELECT n FROM v_old",
            &["made emptied"],
        ),
    ] {
        let result = runs(&db, &on, &s, sql).await;
        assert_eq!(code(&result), Some("X_SQL_REMOVES"), "{sql}: {result:?}");
        assert_eq!(told(&result.removed.unwrap()), expected, "{sql}");
    }
}

/// `ALTER TABLE` may write a table anew with every row, and its partitions too.
#[tokio::test]
async fn a_table_that_is_written_anew_is_not_emptied() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let s = world(&mut db).await;
    db.exec(&format!(
        "CREATE TABLE {s}.parts (n int) PARTITION BY LIST (n); \
         CREATE TABLE {s}.part1 PARTITION OF {s}.parts FOR VALUES IN (1); \
         INSERT INTO {s}.parts VALUES (1); \
         ALTER TABLE {s}.parts OWNER TO {s}; ALTER TABLE {s}.part1 OWNER TO {s}"
    ))
    .await;
    let sql = "ALTER TABLE parts ADD COLUMN r float DEFAULT random()";
    let result = runs(&db, &helper(), &s, sql).await;
    assert_eq!(code(&result), None, "{result:?}");
}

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
