//! What a person agrees may go with a write, on a real Postgres: to which call a yes holds
//! (`src/sql/removed.rs`). Skipped without `BMA_TEST_PG_ADMIN_URL`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod sql_support;

use bma_exec::message::Gone;
use serde_json::json;
use sql_support::removes::{acts, call, runs, victims, world};
use sql_support::{PASSWORD, admin, code, helper, run};

#[tokio::test]
async fn a_yes_holds_to_the_tables_and_to_how_they_go() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let s = world(&mut db).await;
    let on = helper();
    let agreed = |tables: &[(&str, Gone)]| {
        let one = |(table, how): &(&str, Gone)| json!({ "schema": s, "table": table, "how": how.as_str() });
        Some(json!({ "tables": tables.iter().map(one).collect::<Vec<_>>() }))
    };
    let rows = [("victim", Gone::Deleted), ("child", Gone::Deleted)];
    for (sql, removes) in [
        // Another table goes with it than was agreed to.
        (
            "INSERT INTO sink SELECT n FROM v_delete",
            agreed(&rows[..1]),
        ),
        // Rows were agreed to, and the table goes.
        ("INSERT INTO sink SELECT n FROM v_drop", agreed(&rows)),
        ("INSERT INTO sink SELECT n FROM v_empty", agreed(&rows)),
        // Where one can see, a yes to whatever goes is none.
        (
            "INSERT INTO sink SELECT n FROM v_delete",
            Some(json!({ "unseen": true })),
        ),
    ] {
        let result = run(&on, &call(&db, &s, sql, removes)).await;
        assert_eq!(code(&result), Some("X_SQL_REMOVES"), "{sql}: {result:?}");
        assert_eq!(victims(&mut db, &s).await, 3);
    }
    // More rows than there were: the tables are the same.
    db.exec(&format!("INSERT INTO {s}.victim VALUES (4), (5)"))
        .await;
    let sql = "INSERT INTO sink SELECT n FROM v_delete";
    let result = run(&on, &call(&db, &s, sql, agreed(&rows))).await;
    assert_eq!(code(&result), None, "{result:?}");
    assert_eq!(victims(&mut db, &s).await, 0);
}

#[tokio::test]
async fn where_deletions_are_not_counted_somebody_is_asked() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let s = world(&mut db).await;
    db.exec(&format!("ALTER ROLE {s} SET track_counts = off"))
        .await;
    let sql = "INSERT INTO sink VALUES (1)";
    let result = runs(&db, &helper(), &s, sql).await;
    assert_eq!(code(&result), Some("X_SQL_REMOVES"), "{result:?}");
    assert!(result.removed.unwrap().unseen);
    let agreed = call(&db, &s, sql, Some(json!({ "unseen": true })));
    assert_eq!(code(&run(&helper(), &agreed).await), None);
}

#[tokio::test]
async fn a_removes_of_another_shape_is_refused_before_the_dial() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let s = world(&mut db).await;
    let table = json!({ "schema": s, "table": "victim", "how": "deleted" });
    for removes in [
        json!({}),
        json!({ "tables": [] }),
        json!({ "tables": [], "unseen": false }),
        json!({ "tables": vec![table.clone(); 65] }),
    ] {
        let sql = "INSERT INTO sink VALUES (1)";
        let result = run(&helper(), &call(&db, &s, sql, Some(removes))).await;
        assert_eq!(code(&result), Some("X_BROKER_REQUEST_INVALID"));
        assert_eq!(result.cause.as_deref(), Some("removes"));
    }
    // Nobody would check it: these are asked for by their text, or change nothing.
    for sql in ["DROP TABLE mine", "DELETE FROM mine", "SELECT 1"] {
        let removes = json!({ "tables": [table] });
        let result = run(&helper(), &call(&db, &s, sql, Some(removes))).await;
        assert_eq!(code(&result), Some("X_BROKER_REQUEST_INVALID"), "{sql}");
        assert_eq!(result.cause.as_deref(), Some("removes"));
    }
}

/// A yes names at most 64 tables, each as the database calls it. Where it cannot, the answer says so,
/// and nobody is asked for one that would not hold.
#[tokio::test]
async fn what_no_yes_can_name_is_said_to_be_that() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let s = world(&mut db).await;
    let each = |does: &str| format!("FOR i IN 1..65 LOOP EXECUTE format('{does}', i); END LOOP");
    db.exec(&format!(
        "DO $$ BEGIN {}; END $$; CREATE TABLE {s}.\"of {PASSWORD}\" (n int); {}{}",
        each(&format!("CREATE TABLE {s}.many%s ()")),
        acts(&s, "many", &each("DROP TABLE many%s")),
        acts(&s, "named", &format!("DROP TABLE \"of {PASSWORD}\"")),
    ))
    .await;
    for (view, more, says) in [
        ("v_many", 1, "split the write"),
        ("v_named", 0, "cannot be shown"),
    ] {
        let sql = format!("INSERT INTO sink SELECT n FROM {view}");
        let result = runs(&db, &helper(), &s, &sql).await;
        assert_eq!(code(&result), Some("X_SQL_REMOVES"), "{view}: {result:?}");
        assert!(result.cause.as_ref().unwrap().contains(says), "{result:?}");
        assert!(!format!("{result:?}").contains(PASSWORD));
        let removed = result.removed.unwrap();
        assert!(removed.cannot_agree && removed.more == more, "{removed:?}");
    }
}
