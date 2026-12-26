//! What nobody can see, on a real Postgres: it is never said to be nothing, and it hides nothing that was
//! seen (`src/sql/pg_look.rs`). Skipped without `BMA_TEST_PG_ADMIN_URL`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod sql_support;

use serde_json::json;
use sql_support::removes::{acts, call, runs, told, victims, world};
use sql_support::{admin, code, helper, run, unique};

/// Rows of another server, and rows another engine keeps, are in no counter of this session.
#[tokio::test]
async fn what_is_written_elsewhere_is_not_said_to_be_seen() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let s = world(&mut db).await;
    let port = db.count("SELECT current_setting('port')::bigint").await;
    let database = db.database.clone();
    db.exec(&format!(
        "CREATE EXTENSION IF NOT EXISTS postgres_fdw; \
         CREATE SERVER {s}_far FOREIGN DATA WRAPPER postgres_fdw \
           OPTIONS (host '127.0.0.1', port '{port}', dbname '{database}'); \
         CREATE USER MAPPING FOR CURRENT_USER SERVER {s}_far; \
         CREATE FOREIGN TABLE {s}.far (id int) SERVER {s}_far \
           OPTIONS (schema_name '{s}', table_name 'other2'); \
         ALTER FOREIGN TABLE {s}.far OPTIONS (ADD updatable 'true'); \
         ALTER FOREIGN TABLE {s}.far RENAME COLUMN id TO n; \
         CREATE ACCESS METHOD {s}_engine TYPE TABLE HANDLER heap_tableam_handler; \
         CREATE TABLE {s}.odd (n int) USING {s}_engine; INSERT INTO {s}.odd VALUES (1); \
         GRANT SELECT ON {s}.odd TO {s}; {} {} {} {}",
        acts(&s, "far", "DELETE FROM far"),
        acts(&s, "odd", "DELETE FROM odd"),
        acts(&s, "near", "PERFORM 1 FROM far; PERFORM 1 FROM odd"),
        acts(&s, "both", "DELETE FROM far; DELETE FROM victim"),
    ))
    .await;
    let on = helper();
    let from = |view: &str| format!("INSERT INTO sink SELECT n FROM {view}");
    // What the server counts of another engine's table is told, and not taken for all.
    for (view, counted) in [("v_far", vec![]), ("v_odd", vec!["odd deleted 1"])] {
        let result = runs(&db, &on, &s, &from(view)).await;
        assert_eq!(code(&result), Some("X_SQL_REMOVES"), "{view}: {result:?}");
        let removed = result.removed.unwrap();
        assert!(removed.unseen, "{view}");
        assert_eq!(told(&removed), counted, "{view}");
    }
    // Reading there takes nothing away, and hides nothing.
    let result = runs(&db, &on, &s, &from("v_near")).await;
    assert_eq!(code(&result), None, "{result:?}");
    let reads = "INSERT INTO sink WITH x AS (SELECT 1 FROM odd) SELECT n FROM v_delete, x";
    let removed = runs(&db, &on, &s, reads).await.removed.unwrap();
    assert_eq!(told(&removed), ["child deleted 1", "victim deleted 3"]);
    assert!(!removed.unseen);

    // Both are told, and a yes to one of them is none to the other.
    let sql = from("v_both");
    let table = |name: &str| json!({ "schema": s, "table": name, "how": "deleted" });
    let tables = json!([table("child"), table("victim")]);
    for removes in [
        None,
        Some(json!({ "unseen": true })),
        Some(json!({ "tables": tables })),
    ] {
        let result = run(&on, &call(&db, &s, &sql, removes)).await;
        assert_eq!(code(&result), Some("X_SQL_REMOVES"), "{result:?}");
        let removed = result.removed.unwrap();
        assert_eq!(told(&removed), ["child deleted 1", "victim deleted 3"]);
        assert!(removed.unseen);
        assert_eq!(victims(&mut db, &s).await, 3);
    }
    let both = json!({ "tables": tables, "unseen": true });
    let result = run(&on, &call(&db, &s, &sql, Some(both))).await;
    assert_eq!(code(&result), None, "{result:?}");
    assert_eq!(victims(&mut db, &s).await, 0);
}

/// The server counts at the start, and a function of a superuser switches that off.
#[tokio::test]
async fn counters_that_are_switched_off_meanwhile_say_nothing() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let s = world(&mut db).await;
    db.exec(&acts(
        &s,
        "off",
        "PERFORM set_config('track_counts', 'off', true); DELETE FROM victim",
    ))
    .await;
    let result = runs(&db, &helper(), &s, "INSERT INTO sink SELECT n FROM v_off").await;
    assert_eq!(code(&result), Some("X_SQL_REMOVES"), "{result:?}");
    assert!(result.removed.unwrap().unseen);
    assert_eq!(victims(&mut db, &s).await, 3);
}

/// A look that fails must not end the transaction it looks at: `COMMIT` would then undo it without a
/// word, and the answer would say that it was done.
#[tokio::test]
async fn a_look_that_fails_leaves_the_write_as_it_is() {
    let Some(mut server) = admin::pg().await else {
        return;
    };
    for catalog in ["pg_locks", "pg_attribute"] {
        let mut db = server.database(&unique("bma_look")).await;
        let s = world(&mut db).await;
        db.exec(&format!(
            "REVOKE SELECT ON pg_catalog.{catalog} FROM PUBLIC; REVOKE SELECT ({}) \
             ON pg_catalog.{catalog} FROM PUBLIC",
            if catalog == "pg_locks" {
                "pid"
            } else {
                "attrelid"
            }
        ))
        .await;
        let sql = "INSERT INTO sink VALUES (1)";
        let result = runs(&db, &helper(), &s, sql).await;
        assert_eq!(
            code(&result),
            Some("X_SQL_REMOVES"),
            "{catalog}: {result:?}"
        );
        assert!(result.removed.unwrap().unseen, "{catalog}");
        let left = format!("SELECT count(*) FROM {s}.sink");
        assert_eq!(db.count(&left).await, 0, "{catalog}");
        let agreed = call(&db, &s, sql, Some(json!({ "unseen": true })));
        let result = run(&helper(), &agreed).await;
        assert_eq!(code(&result), None, "{catalog}: {result:?}");
        assert_eq!(db.count(&left).await, 1, "{catalog}: ok means done");
    }
}
