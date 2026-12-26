//! What a statement's own text says that it removes, on a real Postgres: that much is expected, table
//! by table and row by row, and hides nothing else (`src/sql/says.rs`). Skipped without
//! `BMA_TEST_PG_ADMIN_URL`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod sql_support;

use serde_json::json;
use sql_support::removes::{acts, call, runs, told, victims, world};
use sql_support::{admin, code, helper, run};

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
async fn as_many_rows_as_the_statement_reports_are_expected() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let s = world(&mut db).await;
    db.exec(&format!(
        "CREATE TABLE {s}.parts (n int) PARTITION BY LIST (n); \
         CREATE TABLE {s}.part1 PARTITION OF {s}.parts FOR VALUES IN (1); \
         INSERT INTO {s}.parts VALUES (1), (1); INSERT INTO {s}.mine SELECT generate_series(5, 9); \
         GRANT SELECT, DELETE ON {s}.parts TO {s}"
    ))
    .await;
    let on = helper();
    for sql in [
        "DELETE FROM parts WHERE n = 1",
        &format!("DELETE FROM {s}.\"mine\" AS m WHERE m.n = 2"),
        "MERGE INTO mine USING (VALUES (1), (5)) v (n) ON mine.n = v.n \
         WHEN MATCHED AND v.n = 1 THEN DELETE WHEN MATCHED THEN UPDATE SET n = 6",
    ] {
        let result = runs(&db, &on, &s, sql).await;
        assert_eq!(code(&result), None, "{sql}: {result:?}");
    }
    // More rows than are answered are deleted all the same.
    let mut call = call(&db, &s, "DELETE FROM mine WHERE n > 5 RETURNING n", None);
    call["request"]["max_rows"] = json!(1);
    let result = run(&on, &call).await;
    assert_eq!(code(&result), None, "{result:?}");
}

/// The text names the table, and more goes from it than the text says.
#[tokio::test]
async fn more_rows_of_the_texts_own_table_are_told() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let s = world(&mut db).await;
    db.exec(&format!(
        "CREATE TABLE {s}.tree (id int PRIMARY KEY, up int REFERENCES {s}.tree ON DELETE CASCADE); \
         INSERT INTO {s}.tree VALUES (1, NULL), (2, 1), (3, 2); \
         CREATE TABLE {s}.old (id int); CREATE TABLE {s}.old1 () INHERITS ({s}.old); \
         INSERT INTO {s}.old VALUES (1); INSERT INTO {s}.old1 VALUES (1), (2); \
         INSERT INTO {s}.sink VALUES (1); \
         GRANT SELECT, DELETE ON {s}.tree, {s}.old TO {s}; {}",
        acts(&s, "old1", "DELETE FROM old1")
    ))
    .await;
    let on = helper();
    let rows: &[&str] = &["child deleted 1", "victim deleted 3"];
    for (sql, expected) in [
        ("DELETE FROM tree WHERE id = 1", &["tree deleted 3"][..]),
        (
            "WITH d AS (DELETE FROM victim WHERE false) INSERT INTO sink SELECT n FROM v_delete",
            rows,
        ),
        (
            "DELETE FROM victim WHERE id IN (SELECT n + 90 FROM v_delete)",
            rows,
        ),
        (
            "DELETE FROM ONLY old WHERE id = 9 AND id IN (SELECT n FROM v_old1)",
            &[],
        ),
        (
            "DELETE FROM ONLY old WHERE id IN (SELECT n FROM v_old1)",
            &["old deleted 1", "old1 deleted 2"],
        ),
        (
            "WITH d AS (DELETE FROM sink WHERE n = 1 RETURNING n) INSERT INTO mine SELECT n FROM d",
            &["sink deleted 1"],
        ),
        (
            "MERGE INTO sink USING v_delete v ON sink.n = v.n + 9 WHEN MATCHED THEN DELETE",
            rows,
        ),
    ] {
        let result = runs(&db, &on, &s, sql).await;
        let named = result.removed.as_ref().map(told).unwrap_or_default();
        assert_eq!(named, expected, "{sql}: {result:?}");
    }
}

#[tokio::test]
async fn what_goes_with_the_texts_own_rows_is_told() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let s = world(&mut db).await;
    let on = helper();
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

/// A name with a quote in it is one table, and the one beside it another.
#[tokio::test]
async fn a_name_with_quotes_in_it_is_the_table_it_names() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let s = world(&mut db).await;
    let (one, two) = (r#""a""b""#, r#""a""""b""#);
    db.exec(&format!(
        "CREATE TABLE {s}.{one} (n int); CREATE TABLE {s}.{two} (n int); \
         INSERT INTO {s}.{one} VALUES (1); INSERT INTO {s}.{two} VALUES (1); \
         GRANT SELECT, DELETE ON {s}.{one}, {s}.{two} TO {s}; {}",
        acts(&s, "one", &format!("DELETE FROM {one}"))
    ))
    .await;
    let on = helper();
    let sql = format!("DELETE FROM {two} WHERE n = 2 AND n IN (SELECT n FROM v_one)");
    assert_eq!(code(&runs(&db, &on, &s, &sql).await), None);
    let sql = format!("DELETE FROM {two} WHERE n IN (SELECT n FROM v_one)");
    let result = runs(&db, &on, &s, &sql).await;
    assert_eq!(told(&result.removed.unwrap()), ["a\"b deleted 1"]);
    let sql = format!("DELETE FROM {two} WHERE n = 1");
    let result = runs(&db, &on, &s, &sql).await;
    assert_eq!(code(&result), None, "{result:?}");
}

/// Emptying a table takes its counter back, so its rows would leave room for those of another one.
#[tokio::test]
async fn rows_of_one_partition_do_not_stand_in_for_anothers() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let s = world(&mut db).await;
    db.exec(&format!(
        "CREATE TABLE {s}.parts (n int) PARTITION BY LIST (n); \
         CREATE TABLE {s}.part1 PARTITION OF {s}.parts FOR VALUES IN (1); \
         CREATE TABLE {s}.part2 PARTITION OF {s}.parts FOR VALUES IN (2); \
         INSERT INTO {s}.parts VALUES (1), (1), (1), (2), (2); GRANT SELECT, DELETE ON {s}.parts TO {s}; \
         CREATE TABLE {s}.steps (n int); \
         CREATE FUNCTION {s}.on_part() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER \
           SET search_path = {s} AS $$ BEGIN INSERT INTO steps VALUES (1); RETURN NULL; END $$; \
         CREATE TRIGGER t AFTER DELETE ON {s}.parts FOR EACH STATEMENT EXECUTE FUNCTION {s}.on_part(); \
         CREATE FUNCTION {s}.on_step() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER \
           SET search_path = {s} AS $$ BEGIN TRUNCATE part1; DELETE FROM part2; RETURN NULL; END $$; \
         CREATE CONSTRAINT TRIGGER t AFTER INSERT ON {s}.steps DEFERRABLE INITIALLY DEFERRED \
           FOR EACH ROW EXECUTE FUNCTION {s}.on_step()"
    ))
    .await;
    let result = runs(&db, &helper(), &s, "DELETE FROM parts WHERE n = 1").await;
    let named = told(&result.removed.unwrap());
    assert_eq!(named, ["part1 emptied", "part2 deleted 2"]);
}
