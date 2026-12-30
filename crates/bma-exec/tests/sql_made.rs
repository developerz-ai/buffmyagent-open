//! The databases and logins a test makes are gone when it ends, by a failed assertion too, with a
//! session of its login still open in a transaction (`sql_support::made`). Every other `sql_` test
//! rests on it, and some make a login that may do anything.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod sql_support;

use sql_support::{PASSWORD, admin, admin_url, unique};
use sqlx::mysql::MySqlConnectOptions;
use sqlx::postgres::PgConnectOptions;
use sqlx::{AssertSqlSafe, ConnectOptions as _};

/// Runs a test that ends by a panic, on a thread of its own as every test is.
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
    ends_badly(async move {
        let mut db = admin::pg().await.unwrap();
        db.exec(&format!(
            "CREATE ROLE {inside} SUPERUSER LOGIN PASSWORD '{PASSWORD}'; \
             CREATE SCHEMA {inside} AUTHORIZATION {inside}"
        ))
        .await;
        // A second database, in which the role owns something too.
        let mut other = db.database(&format!("{inside}_db")).await;
        other
            .exec(&format!("CREATE SCHEMA s AUTHORIZATION {inside}"))
            .await;
        let url = admin_url("BMA_TEST_PG_ADMIN_URL").unwrap();
        let login: PgConnectOptions = url.parse().unwrap();
        let login = login.username(&inside).password(PASSWORD);
        let mut open = login.connect().await.unwrap();
        let sql = format!("BEGIN; CREATE TABLE {inside}.t (n int)");
        let begun = sqlx::raw_sql(AssertSqlSafe(sql)).execute(&mut open).await;
        begun.unwrap();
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
        panic!("the assertion");
    });
    let left = format!(
        "SELECT (SELECT COUNT(*) FROM mysql.user WHERE user LIKE '{name}%') \
              + (SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME LIKE '{name}%')"
    );
    assert_eq!(db.count(&left).await, 0);
}
