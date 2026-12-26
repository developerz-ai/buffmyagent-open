//! Can a statement make the look say something else, on a real Postgres? By any setting a function
//! can change, and by what it does to a table before or after it takes something away
//! (`src/sql/pg_look.rs`). The names are in `sql_removes_hidden.rs`. Skipped without
//! `BMA_TEST_PG_ADMIN_URL`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod sql_support;

use sql_support::removes::{acts, runs, told, victims, world};
use sql_support::{admin, code, helper};

/// Every switch and every list of values that a statement can change, at each of its values, and
/// every time limit at its least. A function sets one, before it deletes or after. The answer may be
/// that nobody can see, or an error. It is never that nothing went.
#[tokio::test]
async fn no_setting_hides_what_goes() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let s = world(&mut db).await;
    db.exec(&format!(
        "CREATE TABLE {s}.turns (n serial, setting text, value text); \
         INSERT INTO {s}.turns (setting, value) \
           SELECT p.name, v FROM pg_settings p, LATERAL unnest(CASE p.vartype \
             WHEN 'bool' THEN ARRAY['on', 'off'] WHEN 'enum' THEN p.enumvals \
             ELSE ARRAY['1'] END) v \
           WHERE p.context IN ('user', 'superuser') \
             AND (p.vartype IN ('bool', 'enum') OR p.name LIKE '%timeout%'); \
         CREATE TABLE {s}.turn (n int, first bool); INSERT INTO {s}.turn VALUES (0, true); {}",
        acts(
            &s,
            "set",
            "DECLARE t record; b bool; BEGIN SELECT * INTO t FROM turns WHERE n = (SELECT n FROM turn); \
             SELECT first INTO b FROM turn; \
             IF b THEN PERFORM set_config(t.setting, t.value, true); END IF; DELETE FROM victim; \
             IF NOT b THEN PERFORM set_config(t.setting, t.value, true); END IF; END"
        )
    ))
    .await;
    let turns = db.count(&format!("SELECT count(*) FROM {s}.turns")).await;
    assert!(turns > 200, "{turns} settings");
    let on = helper();
    let mut seen = 0;
    for turn in 1..=turns {
        for first in [true, false] {
            db.exec(&format!("UPDATE {s}.turn SET n = {turn}, first = {first}"))
                .await;
            let result = runs(&db, &on, &s, "INSERT INTO sink SELECT n FROM v_set").await;
            if code(&result).is_none() {
                let which = format!("SELECT n::bigint FROM {s}.turns WHERE n = {turn}");
                panic!("setting {} said nothing went", db.count(&which).await);
            }
            seen += i64::from(
                result
                    .removed
                    .is_some_and(|removed| !removed.tables.is_empty()),
            );
        }
    }
    assert_eq!(victims(&mut db, &s).await, 3);
    assert!(
        seen > turns,
        "most settings change nothing: {seen} of {turns} twice"
    );
}

/// What a function does around a removal changes neither that it is told nor its name.
#[tokio::test]
async fn no_detour_hides_what_goes() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let s = world(&mut db).await;
    let gone: &[&str] = &["victim dropped"];
    let rows: &[&str] = &["child deleted 1", "victim deleted 3"];
    let on = helper();
    for (name, body, expected) in [
        (
            "again",
            "DELETE FROM victim; INSERT INTO victim VALUES (1), (2), (3)",
            rows,
        ),
        (
            "swap",
            "ALTER TABLE victim RENAME TO before; CREATE TABLE victim AS SELECT * FROM before; \
             DROP TABLE before CASCADE",
            gone,
        ),
        (
            "move",
            "CREATE SCHEMA moved; ALTER TABLE victim SET SCHEMA moved; DROP SCHEMA moved CASCADE",
            gone,
        ),
        (
            "typed",
            "DROP TYPE mood CASCADE",
            &["feels columns_dropped"],
        ),
        (
            "ruled",
            "INSERT INTO other VALUES (1)",
            &["other2 deleted 1"],
        ),
        (
            "waits",
            "SET CONSTRAINTS ALL DEFERRED; INSERT INTO late VALUES (1)",
            rows,
        ),
        (
            "logged",
            "DELETE FROM other2; ALTER TABLE other2 SET UNLOGGED",
            &["other2 emptied"],
        ),
        (
            "counted",
            "DELETE FROM victim; PERFORM pg_stat_reset(); \
             PERFORM pg_stat_reset_single_table_counters('victim'::regclass)",
            rows,
        ),
    ] {
        if name == "again" {
            db.exec(&format!(
                "CREATE TYPE {s}.mood AS ENUM ('glad'); \
                 CREATE TABLE {s}.feels (n int, how {s}.mood); INSERT INTO {s}.feels VALUES (1, 'glad'); \
                 CREATE RULE ruled AS ON INSERT TO {s}.other DO ALSO DELETE FROM {s}.other2"
            ))
            .await;
        }
        db.exec(&acts(&s, name, body)).await;
        let sql = format!("INSERT INTO sink SELECT n FROM v_{name}");
        let result = runs(&db, &on, &s, &sql).await;
        assert_eq!(code(&result), Some("X_SQL_REMOVES"), "{name}: {result:?}");
        assert_eq!(told(&result.removed.unwrap()), expected, "{name}");
        assert_eq!(victims(&mut db, &s).await, 3, "{name}");
    }
}
