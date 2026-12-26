//! `ALTER TABLE`, which may write a table anew, on a real Postgres (`src/sql/pg_look.rs`). Skipped without
//! `BMA_TEST_PG_ADMIN_URL`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod sql_support;

use sql_support::removes::{runs, told, world};
use sql_support::{admin, code, helper, unique};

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

/// Django makes its foreign keys so. A session that wrote to such a table is used again.
#[tokio::test]
async fn an_alter_after_an_insert_is_not_asked_about() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let s = world(&mut db).await;
    db.exec(&format!(
        "CREATE TABLE {s}.lines (n int REFERENCES {s}.victim DEFERRABLE INITIALLY DEFERRED); \
         ALTER TABLE {s}.lines OWNER TO {s}"
    ))
    .await;
    let on = helper();
    for turn in 0..4 {
        for sql in [
            "INSERT INTO lines VALUES (1)".to_owned(),
            format!("ALTER TABLE lines ADD COLUMN c{turn} int"),
        ] {
            let result = runs(&db, &on, &s, &sql).await;
            assert_eq!(code(&result), None, "turn {turn}, {sql}: {result:?}");
        }
    }
}

/// A new file is expected of the table the text alters. An event trigger that empties it is not.
#[tokio::test]
async fn a_table_that_is_emptied_while_it_is_altered_is_told() {
    let Some(mut server) = admin::pg().await else {
        return;
    };
    for (refill, sql) in [
        ("", "ALTER TABLE mine ADD COLUMN r float DEFAULT random()"),
        (
            "INSERT INTO mine (n) VALUES (7);",
            "ALTER TABLE mine ADD COLUMN c int",
        ),
    ] {
        let mut db = server.database(&unique("bma_alter")).await;
        let s = world(&mut db).await;
        db.exec(&format!(
            "CREATE FUNCTION {s}.after_alter() RETURNS event_trigger LANGUAGE plpgsql \
               SECURITY DEFINER SET search_path = {s} AS $$ BEGIN TRUNCATE mine; {refill} END $$; \
             CREATE EVENT TRIGGER after_alter ON ddl_command_end WHEN TAG IN ('ALTER TABLE') \
               EXECUTE FUNCTION {s}.after_alter()"
        ))
        .await;
        let result = runs(&db, &helper(), &s, sql).await;
        assert_eq!(code(&result), Some("X_SQL_REMOVES"), "{sql}: {result:?}");
        assert_eq!(told(&result.removed.unwrap()), ["mine emptied"], "{sql}");
    }
}
