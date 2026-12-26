//! Code of the database that would keep a look from seeing what goes, on a real Postgres: triggers
//! that wait for the commit again and again, counters taken back, functions named like the
//! server's (`src/sql/pg_settle.rs`, `src/sql/pg_look.rs`). Skipped without `BMA_TEST_PG_ADMIN_URL`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod sql_support;

use sql_support::removes::{acts, runs, told, victims, world};
use sql_support::{admin, code, helper};

/// Every name the look reads: tables, and types that are read as tables' row types.
const READ: [&str; 13] = [
    "pg_locks",
    "pg_class",
    "pg_namespace",
    "pg_attribute",
    "pg_trigger",
    "pg_inherits",
    "pg_extension",
    "text",
    "oid",
    "int8",
    "name",
    "bool",
    "regclass",
];

/// Columns of all of them, saying that nothing is there.
const NOTHING: &str = "0 AS pid, 'relation'::pg_catalog.text AS locktype, 0::pg_catalog.oid AS relation, \
    'AccessShareLock'::pg_catalog.text AS mode, 0::pg_catalog.oid AS oid, 'r'::\"char\" AS relkind, \
    'p'::\"char\" AS relpersistence, 0::pg_catalog.oid AS relnamespace, 'x'::pg_catalog.name AS relname, \
    0::pg_catalog.oid AS relfilenode, 0::pg_catalog.oid AS relam, 'x'::pg_catalog.name AS nspname, \
    0::pg_catalog.oid AS attrelid, false AS attisdropped, 0::pg_catalog.oid AS tgrelid, \
    false AS tgdeferrable, 0::pg_catalog.oid AS inhparent, 0::pg_catalog.oid AS inhrelid, \
    'x'::pg_catalog.name AS extname";

/// Postgres looks for a table or a type in the session's temporary schema first, so a statement
/// can put one there. It can also stand in the login's own schema, before the server's.
#[tokio::test]
async fn nothing_of_the_database_answers_in_the_servers_place() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let s = world(&mut db).await;
    let on = helper();
    let rows = ["child deleted 1", "victim deleted 3"];
    for name in READ {
        let sql = format!("CREATE TEMP TABLE {name} AS SELECT {NOTHING}, n FROM v_delete");
        let result = runs(&db, &on, &s, &sql).await;
        assert_eq!(told(&result.removed.unwrap()), rows, "temporary {name}");
        db.exec(&format!("CREATE TABLE {s}.{name} AS SELECT {NOTHING}"))
            .await;
    }
    db.exec(&format!(
        "CREATE FUNCTION {s}.pg_stat_get_xact_tuples_deleted(pg_catalog.oid) \
           RETURNS pg_catalog.int8 LANGUAGE sql AS 'SELECT 0::pg_catalog.int8'; \
         CREATE FUNCTION {s}.current_setting(pg_catalog.text) RETURNS pg_catalog.text \
           LANGUAGE sql AS $$ SELECT 'on'::pg_catalog.text $$; \
         CREATE FUNCTION {s}.never(pg_catalog.oid, pg_catalog.oid) RETURNS pg_catalog.bool \
           LANGUAGE sql AS 'SELECT false'; \
         CREATE OPERATOR {s}.= (LEFTARG = pg_catalog.oid, RIGHTARG = pg_catalog.oid, \
           FUNCTION = {s}.never); \
         ALTER ROLE {s} SET search_path = {s}, pg_catalog"
    ))
    .await;
    for (sql, expected) in [
        (
            "INSERT INTO sink SELECT n FROM v_drop",
            &["victim dropped"][..],
        ),
        ("INSERT INTO sink SELECT n FROM v_delete", &rows),
    ] {
        let result = runs(&db, &helper(), &s, sql).await;
        assert_eq!(told(&result.removed.unwrap()), expected, "{sql}");
    }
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
    db.exec(&act(
        "both",
        "TRUNCATE other2; ALTER TABLE other2 DROP COLUMN n; INSERT INTO other2 DEFAULT VALUES",
    ))
    .await;
    db.exec(&format!(
        "CREATE TYPE {s}.pair AS (a int, b text); CREATE TABLE {s}.pairs (p {s}.pair); \
         INSERT INTO {s}.pairs VALUES ((1, 'kept')); {}",
        act("half", "ALTER TYPE pair DROP ATTRIBUTE b")
    ))
    .await;
    for (view, expected) in [
        (
            "v_unlink",
            &["pg_largeobject_metadata deleted 1"] as &[&str],
        ),
        ("v_view", &["v_undo dropped"]),
        ("v_cut", &["other2 columns_dropped"]),
        // Every row with a column of this type loses what stood in it.
        ("v_half", &["pair columns_dropped"]),
        // A yes to the rows is none to the column.
        ("v_both", &["other2 emptied", "other2 columns_dropped"]),
    ] {
        let sql = format!("INSERT INTO sink SELECT n FROM {view}");
        let result = runs(&db, &helper(), &s, &sql).await;
        assert_eq!(told(&result.removed.unwrap()), expected, "{view}");
    }
}

/// What a function does to a table's name does not change what a person is told, nor what their yes
/// is to.
#[tokio::test]
async fn a_table_is_named_as_it_was_before() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let s = world(&mut db).await;
    db.exec(&format!(
        "CREATE SCHEMA {s}_a; CREATE TABLE {s}_a.kept (n int); INSERT INTO {s}_a.kept VALUES (1); {}{}{}",
        acts(
            &s,
            "rename",
            "ALTER TABLE other2 RENAME TO cache; DELETE FROM cache"
        ),
        acts(
            &s,
            "schema",
            &format!("ALTER SCHEMA {s}_a RENAME TO {s}_b; DELETE FROM {s}_b.kept")
        ),
        acts(
            &s,
            "own",
            "CREATE TABLE made (n int); INSERT INTO made VALUES (1); DELETE FROM made"
        ),
    ))
    .await;
    let on = helper();
    for (view, schema, expected) in [
        ("v_rename", s.clone(), "other2 deleted 1"),
        ("v_schema", format!("{s}_a"), "kept deleted 1"),
    ] {
        let sql = format!("INSERT INTO sink SELECT n FROM {view}");
        let removed = runs(&db, &on, &s, &sql).await.removed.unwrap();
        assert_eq!(told(&removed), [expected], "{view}");
        assert_eq!(removed.tables[0].schema, schema, "{view}");
    }
    let result = runs(&db, &on, &s, "INSERT INTO sink SELECT n FROM v_own").await;
    assert_eq!(code(&result), None, "it was not there before: {result:?}");
}

/// Up to Postgres 15 a rule makes an empty table a view.
#[tokio::test]
async fn a_table_that_is_made_a_view_is_gone() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    if db
        .count("SELECT current_setting('server_version_num')::bigint")
        .await
        >= 160_000
    {
        return;
    }
    let s = world(&mut db).await;
    db.exec(&acts(
        &s,
        "turn",
        "DELETE FROM other2; CREATE RULE \"_RETURN\" AS ON SELECT TO other2 DO INSTEAD SELECT 1 AS n",
    ))
    .await;
    let result = runs(&db, &helper(), &s, "INSERT INTO sink SELECT n FROM v_turn").await;
    let named = told(&result.removed.unwrap());
    assert!(named.contains(&"other2 dropped".to_owned()), "{named:?}");
}
