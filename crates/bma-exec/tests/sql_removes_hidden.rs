//! Code of the database that would keep a look from seeing what goes, on a real Postgres: triggers
//! that wait for the commit again and again, counters taken back, functions named like the
//! server's (`src/sql/pg_settle.rs`, `src/sql/pg_look.rs`). Skipped without `BMA_TEST_PG_ADMIN_URL`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod sql_support;

use serde_json::json;
use sql_support::removes::{acts, call, runs, told, victims, world};
use sql_support::{admin, code, helper, run, unique};

/// Whoever may make a function may give it any name: what is asked is asked of the server's own.
#[tokio::test]
async fn nothing_of_the_database_answers_in_the_servers_place() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let s = world(&mut db).await;
    db.exec(&format!(
        "CREATE FUNCTION {s}.pg_stat_get_xact_tuples_deleted(oid) RETURNS bigint LANGUAGE sql \
           AS 'SELECT 0::bigint'; \
         CREATE FUNCTION {s}.current_setting(text) RETURNS text LANGUAGE sql AS $$ SELECT 'on' $$; \
         CREATE TABLE {s}.pg_locks (n int); CREATE TABLE {s}.pg_class (n int); \
         ALTER ROLE {s} SET search_path = {s}, pg_catalog"
    ))
    .await;
    let result = runs(&db, &helper(), &s, "INSERT INTO sink SELECT n FROM v_drop").await;
    assert_eq!(told(&result.removed.unwrap()), ["victim dropped"]);
    let result = runs(
        &db,
        &helper(),
        &s,
        "INSERT INTO sink SELECT n FROM v_delete",
    )
    .await;
    assert_eq!(
        told(&result.removed.unwrap()),
        ["child deleted 1", "victim deleted 3"]
    );
}

/// A trigger that waits for the commit may put another one in line, or itself. The commit would
/// run them all, so all are run before the look.
#[tokio::test]
async fn what_waits_for_the_commit_is_run_before_the_look() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let s = world(&mut db).await;
    let waits = |table: &str, body: &str| {
        format!(
            "CREATE TABLE {s}.{table} (n int); GRANT INSERT ON {s}.{table} TO {s}; \
             CREATE FUNCTION {s}.on_{table}() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER \
               SET search_path = {s} AS $$ BEGIN SET CONSTRAINTS ALL DEFERRED; {body}; \
               RETURN NULL; END $$; \
             CREATE CONSTRAINT TRIGGER late AFTER INSERT ON {s}.{table} DEFERRABLE \
               INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION {s}.on_{table}();"
        )
    };
    db.exec(&waits(
        "thrice",
        "IF NEW.n < 3 THEN INSERT INTO thrice VALUES (NEW.n + 1); \
         ELSE DELETE FROM victim; END IF",
    ))
    .await;
    db.exec(&waits("endless", "INSERT INTO endless VALUES (1)"))
        .await;
    db.exec(&waits("notes", "INSERT INTO sink VALUES (NEW.n)"))
        .await;
    let on = helper();
    let result = runs(&db, &on, &s, "INSERT INTO thrice VALUES (1)").await;
    let named = told(&result.removed.unwrap());
    assert_eq!(named, ["child deleted 1", "victim deleted 3"]);
    let result = runs(&db, &on, &s, "INSERT INTO endless VALUES (1)").await;
    assert!(result.removed.unwrap().unseen, "nobody can say");
    assert_eq!(victims(&mut db, &s).await, 3);
    let result = runs(&db, &on, &s, "INSERT INTO notes VALUES (4)").await;
    assert_eq!(code(&result), None, "{result:?}");
    let noted = format!("SELECT count(*) FROM {s}.sink WHERE n = 4");
    assert_eq!(db.count(&noted).await, 1);
}

/// Emptying a table takes its counter back, so a round could seem to have written nothing.
#[tokio::test]
async fn a_counter_that_was_taken_back_proves_nothing() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let s = world(&mut db).await;
    let late = |table: &str| {
        format!(
            "CREATE CONSTRAINT TRIGGER t AFTER INSERT ON {table} DEFERRABLE INITIALLY DEFERRED \
             FOR EACH ROW EXECUTE FUNCTION turn();"
        )
    };
    db.exec(&format!(
        "CREATE TABLE {s}.steps (n int); CREATE TABLE {s}.starts (n int); \
         GRANT INSERT ON {s}.starts TO {s}; \
         CREATE FUNCTION {s}.turn() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER \
           SET search_path = {s} AS $$ \
           DECLARE o text := CASE TG_TABLE_NAME WHEN 'a1' THEN 'b1' ELSE 'a1' END; \
           BEGIN SET CONSTRAINTS ALL DEFERRED; \
           IF (SELECT count(*) FROM steps) < 20 THEN INSERT INTO steps VALUES (1); \
             EXECUTE format('TRUNCATE %I', o); EXECUTE format('INSERT INTO %I VALUES (1)', o); \
           ELSE DELETE FROM victim; END IF; RETURN NULL; END $$; \
         CREATE FUNCTION {s}.start() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER \
           SET search_path = {s} AS $$ BEGIN CREATE TABLE a1 (n int); CREATE TABLE b1 (n int); \
           {} {} INSERT INTO b1 VALUES (1); RETURN NULL; END $$; \
         CREATE TRIGGER t AFTER INSERT ON {s}.starts FOR EACH ROW EXECUTE FUNCTION {s}.start()",
        late("a1"),
        late("b1"),
    ))
    .await;
    let result = runs(&db, &helper(), &s, "INSERT INTO starts VALUES (1)").await;
    assert_eq!(code(&result), Some("X_SQL_REMOVES"), "{result:?}");
    assert!(result.removed.unwrap().unseen);
    assert_eq!(victims(&mut db, &s).await, 3);
}

/// Not only rows of a table hold something, and not only tables are dropped by a name.
#[tokio::test]
async fn views_columns_and_large_objects_are_named_too() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let s = world(&mut db).await;
    let act = |name: &str, body: &str| acts(&s, name, body);
    let object = db.count("SELECT lo_create(0)::bigint").await;
    db.exec(&act("unlink", &format!("PERFORM lo_unlink({object})")))
        .await;
    db.exec(&act("view", "DROP VIEW v_undo")).await;
    db.exec(&act("cut", "ALTER TABLE other2 DROP COLUMN n"))
        .await;
    for (view, expected) in [
        ("v_unlink", "pg_largeobject_metadata deleted 1"),
        ("v_view", "v_undo dropped"),
        ("v_cut", "other2 columns_dropped"),
    ] {
        let sql = format!("INSERT INTO sink SELECT n FROM {view}");
        let result = runs(&db, &helper(), &s, &sql).await;
        assert_eq!(told(&result.removed.unwrap()), [expected], "{view}");
    }
}

/// Rows of another server, and rows another engine keeps, are in no counter of this session.
#[tokio::test]
async fn what_is_kept_elsewhere_is_not_said_to_be_seen() {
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
           OPTIONS (schema_name '{s}', table_name 'victim'); \
         CREATE ACCESS METHOD {s}_engine TYPE TABLE HANDLER heap_tableam_handler; \
         CREATE TABLE {s}.odd (n int) USING {s}_engine; INSERT INTO {s}.odd VALUES (1); {} {}",
        acts(&s, "far", "DELETE FROM far"),
        acts(&s, "odd", "DELETE FROM odd"),
    ))
    .await;
    for view in ["v_far", "v_odd"] {
        let sql = format!("INSERT INTO sink SELECT n FROM {view}");
        let result = runs(&db, &helper(), &s, &sql).await;
        assert_eq!(code(&result), Some("X_SQL_REMOVES"), "{view}: {result:?}");
        assert!(result.removed.unwrap().unseen, "{view}");
        assert_eq!(victims(&mut db, &s).await, 3);
    }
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
