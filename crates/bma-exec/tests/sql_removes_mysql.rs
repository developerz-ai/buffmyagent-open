//! What a write takes away that its text does not say, on a real MySQL or MariaDB. These tell no
//! table, and not every row, so what may have gone is asked about and never named
//! (`src/sql/my_look.rs`). Skipped without `BMA_TEST_MYSQL_ADMIN_URL` (see `sql_support`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod sql_support;

use bma_exec::ExecResult;
use serde_json::{Value, json};
use sql_support::{Login, PASSWORD, admin, code, helper, request, run, unique};

/// A database `<user>_db` whose triggers and functions delete from `victim` (three rows), and a
/// user with every privilege on it.
async fn world(db: &mut admin::My) -> String {
    let user = unique("bma_rm");
    let d = format!("{user}_db");
    let hook = |table: &str, does: &str| {
        [
            format!("CREATE TABLE {d}.{table} (n INT PRIMARY KEY)"),
            format!(
                "CREATE TRIGGER {d}.on_{table} AFTER INSERT ON {d}.{table} FOR EACH ROW {does}"
            ),
        ]
    };
    let mut setup = vec![
        format!("CREATE DATABASE {d}"),
        format!("CREATE TABLE {d}.victim (id INT PRIMARY KEY)"),
        format!("INSERT INTO {d}.victim VALUES (1), (2), (3)"),
        format!("CREATE TABLE {d}.old (id INT PRIMARY KEY) ENGINE = MyISAM"),
        format!("INSERT INTO {d}.old VALUES (1), (2), (3)"),
        format!("CREATE TABLE {d}.parent (id INT PRIMARY KEY)"),
        format!(
            "CREATE TABLE {d}.child (p INT, FOREIGN KEY (p) REFERENCES {d}.parent (id) \
             ON DELETE CASCADE)"
        ),
        format!("INSERT INTO {d}.parent VALUES (1), (2)"),
        format!("INSERT INTO {d}.child VALUES (1), (1), (1), (2)"),
        format!("CREATE VIEW {d}.window AS SELECT id FROM {d}.parent"),
        format!("CREATE TABLE {d}.sink (n INT PRIMARY KEY)"),
        format!("INSERT INTO {d}.sink VALUES (1), (2), (3)"),
    ];
    setup.extend(hook("hooked", &format!("DELETE FROM {d}.victim")));
    setup.extend(hook("hooked2", &format!("DELETE FROM {d}.old")));
    setup.extend(hook(
        "hooked3",
        &format!("REPLACE INTO {d}.victim VALUES (1)"),
    ));
    setup.extend([
        format!("CREATE USER '{user}'@'%' IDENTIFIED BY '{PASSWORD}'"),
        format!("GRANT ALL ON {d}.* TO '{user}'@'%'"),
        format!("CREATE USER '{user}_n'@'%' IDENTIFIED BY '{PASSWORD}'"),
        format!("GRANT SELECT, INSERT, DELETE ON {d}.parent TO '{user}_n'@'%'"),
    ]);
    for sql in setup {
        db.exec(&sql).await;
    }
    user
}

async fn runs(db: &admin::My, user: &str, sql: &str, removes: Option<Value>) -> ExecResult {
    let database = format!("{}_db", user.trim_end_matches("_n"));
    let login = Login {
        host: "127.0.0.1",
        port: db.port,
        database: &database,
        user,
    };
    let mut call = request("mysql", "write", &login, sql, json!([]), json!({}));
    if let Some(removes) = removes {
        call["request"]["removes"] = removes;
    }
    run(&helper(), &call).await
}

fn asks(result: &ExecResult, sql: &str) {
    assert_eq!(code(result), Some("X_SQL_REMOVES"), "{sql}: {result:?}");
    let removed = result.removed.as_ref().unwrap();
    assert!(removed.unseen && removed.tables.is_empty(), "{sql}");
}

#[tokio::test]
async fn a_delete_the_text_does_not_say_is_undone_and_asked_about() {
    let Some(mut db) = admin::mysql().await else {
        return;
    };
    let user = world(&mut db).await;
    let left = format!("SELECT COUNT(*) FROM {user}_db.victim");
    for sql in [
        "INSERT INTO hooked VALUES (1)",
        "INSERT INTO hooked3 VALUES (1)",
        // The text's own removal hides none.
        "REPLACE INTO hooked VALUES (1)",
    ] {
        let result = runs(&db, &user, sql, None).await;
        asks(&result, sql);
        assert!(!result.removed.unwrap().kept, "{sql}");
        assert_eq!(db.count(&left).await, 3, "{sql}");
    }
    let sql = "INSERT INTO hooked VALUES (1)";
    let result = runs(&db, &user, sql, Some(json!({ "unseen": true }))).await;
    assert_eq!(code(&result), None, "{result:?}");
    assert_eq!(db.count(&left).await, 0);
}

#[tokio::test]
async fn a_write_that_takes_nothing_else_away_is_not_asked_about() {
    let Some(mut db) = admin::mysql().await else {
        return;
    };
    let user = world(&mut db).await;
    for sql in [
        "INSERT INTO sink VALUES (4), (5)",
        "INSERT INTO sink SELECT id + 10 FROM victim",
        "UPDATE sink SET n = 6 WHERE n = 1",
        "ALTER TABLE sink ADD COLUMN m INT",
        "CREATE TABLE made (n INT)",
        "SELECT n FROM sink FOR UPDATE",
        // The text says so: it is asked for as what it is.
        "DELETE FROM sink WHERE n = 3",
        "DELETE s FROM sink s JOIN victim v ON v.id = s.n WHERE v.id = 2",
        "REPLACE INTO sink (n) VALUES (4)",
        "REPLACE INTO sink (n) SELECT id FROM victim",
        "DELETE FROM old WHERE id > 0",
    ] {
        let result = runs(&db, &user, sql, None).await;
        assert_eq!(code(&result), None, "{sql}: {result:?}");
    }
}

/// A foreign key takes rows along that no counter holds. So it is looked up before the statement
/// runs, and where the login cannot look it up, nobody can say.
#[tokio::test]
async fn what_a_foreign_key_takes_along_is_asked_about() {
    let Some(mut db) = admin::mysql().await else {
        return;
    };
    let user = world(&mut db).await;
    let narrow = format!("{user}_n");
    let left = format!("SELECT COUNT(*) FROM {user}_db.child");
    for (user, sql) in [
        (&user, "DELETE FROM parent WHERE id = 1"),
        (&user, "DELETE p FROM parent AS p WHERE p.id = 1"),
        (&user, "REPLACE INTO parent VALUES (1)"),
        (&user, "DELETE FROM window WHERE id = 1"),
        (&narrow, "DELETE FROM parent WHERE id = 1"),
    ] {
        asks(&runs(&db, user, sql, None).await, sql);
        assert_eq!(db.count(&left).await, 4, "{sql}");
    }
    let result = runs(&db, &narrow, "INSERT INTO parent VALUES (7)", None).await;
    assert_eq!(code(&result), None, "it deletes nothing: {result:?}");
    let sql = "DELETE FROM parent WHERE id = 1";
    let result = runs(&db, &user, sql, Some(json!({ "unseen": true }))).await;
    assert_eq!(code(&result), None, "{result:?}");
    assert_eq!(db.count(&left).await, 1);
}

/// MyISAM has no rollback. The answer never says that all of it was undone.
#[tokio::test]
async fn what_cannot_be_undone_is_said_to_be_done() {
    let Some(mut db) = admin::mysql().await else {
        return;
    };
    let user = world(&mut db).await;
    let sql = "INSERT INTO hooked2 VALUES (1)";
    let result = runs(&db, &user, sql, None).await;
    asks(&result, sql);
    assert!(result.removed.unwrap().kept);
    let left = format!("SELECT COUNT(*) FROM {user}_db.old");
    assert_eq!(db.count(&left).await, 0);
}
