//! What a write takes away that its text does not say, on a real Postgres: it is rolled back and
//! named (`src/sql/removed.rs`, `src/sql/pg_look.rs`). Skipped without `BMA_TEST_PG_ADMIN_URL` (see
//! `sql_support`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod sql_support;

use bma_exec::message::Dialect;
use sql_support::removes::{call, runs, told, victims, world};
use sql_support::{admin, code, helper, looked_at, run};

#[tokio::test]
async fn what_a_write_would_take_away_is_undone_and_named() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let s = world(&mut db).await;
    let on = helper();
    let rows: &[&str] = &["child deleted 1", "victim deleted 3"];
    let empty: &[&str] = &["child emptied", "victim emptied"];
    for (sql, expected) in [
        ("INSERT INTO sink SELECT n FROM v_delete", rows),
        ("CREATE TABLE made AS SELECT n FROM v_delete", rows),
        // It runs at the commit, which it does not reach.
        ("INSERT INTO late VALUES (1)", rows),
        ("INSERT INTO sink SELECT n FROM v_empty", empty),
        ("CREATE TABLE made AS SELECT n FROM v_refill", empty),
        ("INSERT INTO sink SELECT n FROM v_drop", &["victim dropped"]),
        (
            "CREATE TABLE made AS SELECT n FROM v_drop",
            &["victim dropped"],
        ),
    ] {
        let result = runs(&db, &on, &s, sql).await;
        assert_eq!(code(&result), Some("X_SQL_REMOVES"), "{sql}: {result:?}");
        let removed = result.removed.unwrap();
        assert_eq!(told(&removed), expected, "{sql}");
        assert!(removed.tables.iter().all(|table| table.schema == s));
        assert!(!removed.unseen && !removed.kept && removed.more == 0 && !removed.cannot_agree);
        assert_eq!(victims(&mut db, &s).await, 3, "{sql}");
    }
    let left = format!("SELECT count(*) FROM {s}.sink");
    assert_eq!(db.count(&left).await, 0, "the write itself is undone too");
}

#[tokio::test]
async fn a_write_that_takes_nothing_away_is_not_asked_about() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let s = world(&mut db).await;
    let on = helper();
    for sql in [
        "INSERT INTO sink VALUES (1)",
        "UPDATE mine SET n = 3 WHERE n = 1",
        "INSERT INTO sink SELECT n FROM v_undo",
        "INSERT INTO sink SELECT n FROM v_work",
        "INSERT INTO sink SELECT n FROM v_temp, generate_series(1, 2)",
        "CREATE TABLE made AS SELECT 1 AS n",
        "ALTER TABLE mine ADD COLUMN r float DEFAULT random()",
        "CREATE INDEX ON mine (n)",
        "REFRESH MATERIALIZED VIEW kept",
        // The text says so: it was asked for as what it is.
        "DELETE FROM mine WHERE n = 3",
    ] {
        assert!(looked_at(Dialect::Postgres, sql), "{sql}");
        let result = runs(&db, &on, &s, sql).await;
        assert_eq!(code(&result), None, "{sql}: {result:?}");
        assert_eq!(result.removed, None, "{sql}");
    }
}

/// Its transaction sees what others commit meanwhile. That is neither its doing nor its to tell.
#[tokio::test]
async fn what_another_session_takes_away_meanwhile_is_not_named() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let s = world(&mut db).await;
    let on = helper();
    let takes = format!("DROP TABLE {s}.other; TRUNCATE {s}.other2; DELETE FROM {s}.mine");
    for (sql, expected) in [
        ("INSERT INTO sink SELECT n FROM v_wait", None),
        (
            "INSERT INTO sink SELECT a.n FROM v_wait a, v_delete b",
            Some(vec!["child deleted 1", "victim deleted 3"]),
        ),
    ] {
        let writing = call(&db, &s, sql, None);
        let other = async {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            db.exec(&takes).await;
        };
        let (result, ()) = tokio::join!(run(&on, &writing), other);
        let named = result.removed.as_ref().map(told);
        let expected = expected.map(|names| names.into_iter().map(str::to_owned).collect());
        assert_eq!(named, expected, "{sql}: {result:?}");
        db.exec(&format!(
            "CREATE TABLE {s}.other (n int); INSERT INTO {s}.other2 VALUES (1); \
             INSERT INTO {s}.mine VALUES (1)"
        ))
        .await;
    }
}

/// A session is used again, and its counters are of the server's whole session.
#[tokio::test]
async fn what_the_call_before_deleted_is_not_counted_again() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let s = world(&mut db).await;
    let on = helper();
    for turn in 0..12 {
        for sql in [
            "INSERT INTO mine VALUES (7)",
            "DELETE FROM mine WHERE n = 7",
            "INSERT INTO mine VALUES (8)",
        ] {
            let result = runs(&db, &on, &s, sql).await;
            assert_eq!(code(&result), None, "turn {turn}, {sql}: {result:?}");
        }
    }
}
