//! The databases and logins a test makes are gone when it ends, by a failed assertion too, with
//! sessions of its login still open in a transaction (`sql_support::made`). Every other `sql_` test
//! rests on it, and some make a login that may do anything. What the test did not make stays.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod sql_support;

use sql_support::{PASSWORD, admin, admin_url, unique};
use sqlx::mysql::MySqlConnectOptions;
use sqlx::postgres::PgConnectOptions;
use sqlx::{AssertSqlSafe, ConnectOptions as _};

/// Runs a test that ends by a panic, on a thread of its own as every test is. The sessions it leaves
/// open are sent out of it before: held there, they are still open when it cleans up.
fn ends_badly(test: impl Future<Output = ()> + Send + 'static) {
    let ended = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        runtime.unwrap().block_on(test);
    });
    let said = ended.join().unwrap_err();
    assert_eq!(said.downcast_ref::<&str>(), Some(&"the assertion"));
}

#[tokio::test]
async fn postgres_keeps_no_role_and_no_database_of_a_test_that_failed() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let name = unique("bma_made");
    let inside = name.clone();
    let (keep, _open) = std::sync::mpsc::channel();
    ends_badly(async move {
        let mut db = admin::pg().await.unwrap();
        db.exec(&format!(
            "CREATE ROLE {inside} SUPERUSER LOGIN PASSWORD '{PASSWORD}'; \
             CREATE SCHEMA {inside} AUTHORIZATION {inside}"
        ))
        .await;
        // A second database, in which the role owns something too.
        let mut other = db.database(&format!("{inside}_db")).await;
        let schema = format!("CREATE SCHEMA {inside} AUTHORIZATION {inside}");
        other.exec(&schema).await;
        let url = admin_url("BMA_TEST_PG_ADMIN_URL").unwrap();
        let login: PgConnectOptions = url.parse().unwrap();
        let login = login.username(&inside).password(PASSWORD);
        for database in [&db.database, &other.database] {
            let mut open = login.clone().database(database).connect().await.unwrap();
            let sql = AssertSqlSafe(format!("BEGIN; CREATE TABLE {inside}.t (n int)"));
            sqlx::raw_sql(sql).execute(&mut open).await.unwrap();
            keep.send(open).unwrap();
        }
        panic!("the assertion");
    });
    let left = format!(
        "SELECT (SELECT count(*) FROM pg_roles WHERE rolname LIKE '{name}%') \
              + (SELECT count(*) FROM pg_database WHERE datname LIKE '{name}%')"
    );
    assert_eq!(db.count(&left).await, 0);
}

#[tokio::test]
async fn mysql_keeps_no_user_and_no_database_of_a_test_that_failed() {
    let Some(mut db) = admin::mysql().await else {
        return;
    };
    let name = unique("bma_made");
    let inside = name.clone();
    let (keep, _open) = std::sync::mpsc::channel();
    ends_badly(async move {
        let mut db = admin::mysql().await.unwrap();
        for sql in [
            format!("CREATE DATABASE {inside}"),
            format!("CREATE TABLE {inside}.t (n int PRIMARY KEY) ENGINE = InnoDB"),
            // A foreign key from one database to the other.
            format!("CREATE DATABASE {inside}_far"),
            format!(
                "CREATE TABLE {inside}_far.u (n int, FOREIGN KEY (n) REFERENCES {inside}.t (n)) \
                 ENGINE = InnoDB"
            ),
            format!("CREATE USER '{inside}'@'%' IDENTIFIED BY '{PASSWORD}'"),
            format!("GRANT ALL ON *.* TO '{inside}'@'%'"),
        ] {
            db.exec(&sql).await;
        }
        let url = admin_url("BMA_TEST_MYSQL_ADMIN_URL").unwrap();
        let login: MySqlConnectOptions = url.parse().unwrap();
        let login = login.username(&inside).password(PASSWORD).database(&inside);
        let mut open = login.connect().await.unwrap();
        for sql in ["START TRANSACTION", "INSERT INTO t VALUES (1)"] {
            sqlx::raw_sql(sql).execute(&mut open).await.unwrap();
        }
        keep.send(open).unwrap();
        panic!("the assertion");
    });
    let left = format!(
        "SELECT (SELECT COUNT(*) FROM mysql.user WHERE user LIKE '{name}%') \
              + (SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME LIKE '{name}%')"
    );
    assert_eq!(db.count(&left).await, 0);
}

/// A database that is there already, under a name of this run even.
#[tokio::test]
async fn what_a_test_did_not_make_stays() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let name = unique("bma_made");
    db.exec(&format!("CREATE DATABASE {name}")).await;
    let theirs = format!("CREATE DATABASE {name}");
    let failed = tokio::spawn(async move {
        let mut db = admin::pg().await.unwrap();
        db.exec(&theirs).await;
    });
    assert!(failed.await.is_err(), "it was made twice");
    let there = format!("SELECT count(*) FROM pg_database WHERE datname = '{name}'");
    assert_eq!(db.count(&there).await, 1);
}

/// MySQL commits a statement as it runs: the login of the first would stay when the second failed.
#[tokio::test]
async fn on_mysql_what_makes_a_login_stands_alone() {
    let Some(mut db) = admin::mysql().await else {
        return;
    };
    let user = unique("bma_made");
    let both = format!("CREATE USER '{user}'@'%'; CREATE USER '{user}'@'%'");
    let sent = tokio::spawn(async move { db.exec(&both).await });
    let said = sent.await.unwrap_err().into_panic();
    let said = said.downcast_ref::<String>().unwrap();
    assert!(said.starts_with("two statements"), "{said}");
}
