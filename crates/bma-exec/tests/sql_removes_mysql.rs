//! What a write takes away that its text does not say, on a real MySQL or MariaDB. These tell no
//! table, and not every row, so what may have gone is asked about and never named
//! (`src/sql/my_look.rs`). Skipped without `BMA_TEST_MYSQL_ADMIN_URL` (see `sql_support`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod sql_support;

use bma_exec::ExecResult;
use bma_exec::message::Dialect;
use bma_exec::sql::classify;
use serde_json::{Value, json};
use sql_support::{Login, PASSWORD, admin, code, helper, looked_at, request, run, unique};

/// A database `<user>_db` whose triggers and functions delete from `victim` (three rows), a user with
/// every privilege on it, and a database `<user>_far` which that user cannot see.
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
        format!("CREATE TABLE {d}.known (id INT PRIMARY KEY)"),
        format!("INSERT INTO {d}.known VALUES (1), (2)"),
        format!("CREATE DATABASE {user}_far"),
        format!(
            "CREATE TABLE {user}_far.child (p INT, FOREIGN KEY (p) REFERENCES {d}.known (id) \
             ON DELETE CASCADE)"
        ),
        format!("INSERT INTO {user}_far.child VALUES (1), (1), (2)"),
        format!(
            "CREATE TABLE {d}.comments (id INT PRIMARY KEY, up INT, \
             FOREIGN KEY (up) REFERENCES {d}.comments (id) ON DELETE CASCADE)"
        ),
        format!("INSERT INTO {d}.comments VALUES (1, NULL), (2, 1), (3, 2)"),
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
    let database = format!("{}_db", user.strip_suffix("_n").unwrap_or(user));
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
        "SELECT n FROM sink FOR UPDATE",
        // They commit themselves and run no code of the database, so nobody looks.
        "ALTER TABLE sink ADD COLUMN m INT",
        "CREATE TABLE made (n INT)",
    ] {
        let ddl = sql.starts_with("ALTER") || sql.starts_with("CREATE");
        assert_eq!(looked_at(Dialect::Mysql, sql), !ddl, "{sql}");
        let result = runs(&db, &user, sql, None).await;
        assert_eq!(code(&result), None, "{sql}: {result:?}");
    }
}

/// A foreign key of another database takes rows along, and the server tells this login neither the
/// key nor the rows. So a text that deletes is asked about as one that nobody can see the end of. Its
/// class says so beforehand: with one yes to both, it runs at once.
#[tokio::test]
async fn a_text_that_deletes_may_take_what_nobody_sees() {
    let Some(mut db) = admin::mysql().await else {
        return;
    };
    let user = world(&mut db).await;
    let far = format!("SELECT COUNT(*) FROM {user}_far.child");
    for sql in [
        "DELETE FROM known WHERE id = 1",
        "DELETE FROM sink WHERE n = 3",
        "DELETE s FROM sink s JOIN victim v ON v.id = s.n WHERE v.id = 2",
        "REPLACE INTO sink (n) VALUES (4)",
        "REPLACE INTO sink (n) SELECT id FROM victim",
        "DELETE FROM old WHERE id > 0",
        "DELETE FROM sink WHERE n IN (SELECT id + 5 FROM parent)",
    ] {
        assert!(classify(Dialect::Mysql, sql).removes_unseen, "{sql}");
        let result = runs(&db, &user, sql, None).await;
        asks(&result, sql);
        assert!(!result.removed.unwrap().kept, "it did not run: {sql}");
        assert_eq!(db.count(&far).await, 3, "{sql}");
    }
    for sql in [
        "DELETE FROM known WHERE id = 1",
        "DELETE FROM old WHERE id > 0",
    ] {
        let result = runs(&db, &user, sql, Some(json!({ "unseen": true }))).await;
        assert_eq!(code(&result), None, "{sql}: {result:?}");
    }
    assert_eq!(db.count(&far).await, 1);
}

/// A foreign key takes rows along that no counter holds.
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
        // More rows of the same table go: the server reports one.
        (&user, "DELETE FROM comments WHERE id = 1"),
        (
            &user,
            "DELETE p FROM sink s JOIN parent p ON p.id = s.n WHERE p.id = 1",
        ),
        (
            &user,
            "DELETE FROM p USING parent AS p JOIN sink s ON p.id = s.n WHERE p.id = 1",
        ),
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

/// Who is asked about every write learns to say yes to every write. So an ordinary one is not asked
/// about: with the login a hosted service gives (every right on one database, no more), on tables
/// with foreign keys and with triggers that keep a date, a sum and a log.
#[tokio::test]
async fn an_ordinary_write_of_an_ordinary_login_is_not_asked_about() {
    let Some(mut db) = admin::mysql().await else {
        return;
    };
    let user = unique("bma_shop");
    let d = format!("{user}_db");
    let cascade = "ON DELETE CASCADE ON UPDATE CASCADE";
    for sql in [
        format!("CREATE DATABASE {d}"),
        format!("CREATE TABLE {d}.customers (id INT PRIMARY KEY, name TEXT, spent INT DEFAULT 0)"),
        format!(
            "CREATE TABLE {d}.orders (id INT AUTO_INCREMENT PRIMARY KEY, customer INT, total INT, \
             at DATETIME, UNIQUE (customer, total), \
             FOREIGN KEY (customer) REFERENCES {d}.customers (id) {cascade})"
        ),
        format!(
            "CREATE TABLE {d}.items (id INT AUTO_INCREMENT PRIMARY KEY, order_id INT, \
             FOREIGN KEY (order_id) REFERENCES {d}.orders (id) {cascade})"
        ),
        format!("CREATE TABLE {d}.log (at DATETIME, what TEXT) ENGINE = MyISAM"),
        format!(
            "CREATE TRIGGER {d}.dated BEFORE INSERT ON {d}.orders FOR EACH ROW SET NEW.at = NOW()"
        ),
        format!(
            "CREATE TRIGGER {d}.summed AFTER INSERT ON {d}.orders FOR EACH ROW \
             UPDATE {d}.customers SET spent = spent + NEW.total WHERE id = NEW.customer"
        ),
        format!(
            "CREATE TRIGGER {d}.logged AFTER UPDATE ON {d}.orders FOR EACH ROW \
             INSERT INTO {d}.log VALUES (NOW(), 'order')"
        ),
        format!("CREATE VIEW {d}.recent AS SELECT id, customer, total FROM {d}.orders"),
        format!("CREATE USER '{user}'@'%' IDENTIFIED BY '{PASSWORD}'"),
        // As a console writes it: an underscore of the name is no wildcard.
        format!("GRANT ALL ON `{}`.* TO '{user}'@'%'", d.replace('_', "\\_")),
    ] {
        db.exec(&sql).await;
    }
    for sql in [
        "INSERT INTO customers (id, name) VALUES (1, 'a'), (2, 'b'), (3, 'c')",
        "INSERT INTO orders (customer, total) VALUES (1, 10), (1, 20), (2, 30)",
        "INSERT INTO orders (customer, total) VALUES (1, 10) ON DUPLICATE KEY UPDATE total = 11",
        "INSERT IGNORE INTO orders (customer, total) VALUES (2, 30)",
        "INSERT INTO items (order_id) SELECT id FROM orders",
        "INSERT INTO recent (customer, total) VALUES (3, 5)",
        "INSERT INTO log VALUES (NOW(), 'by hand')",
        "UPDATE orders SET total = total + 1 WHERE customer = 1",
        "UPDATE customers SET id = 9 WHERE id = 2",
        "UPDATE orders o JOIN customers c ON c.id = o.customer SET o.total = 0 WHERE c.name = 'c'",
        "UPDATE recent SET total = 7 WHERE customer = 9",
        "SELECT * FROM orders WHERE customer = 1 FOR UPDATE",
    ] {
        assert!(looked_at(Dialect::Mysql, sql), "{sql}");
        let result = runs(&db, &user, sql, None).await;
        assert_eq!(code(&result), None, "{sql}: {result:?}");
    }
    // Here rows of another table may be at stake.
    for sql in [
        "DELETE FROM items WHERE order_id = 1",
        "DELETE FROM log WHERE what = 'order'",
        "DELETE FROM orders WHERE id = 1",
        "REPLACE INTO customers (id, name) VALUES (1, 'd')",
    ] {
        asks(&runs(&db, &user, sql, None).await, sql);
    }
}
