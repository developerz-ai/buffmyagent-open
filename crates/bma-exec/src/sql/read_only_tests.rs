//! Layer 2 alone (slice 10, step 1): a plain write sent straight into a read connection's
//! session, past the classifier (layer 4), as a role that may write the table (no layer 1). The
//! classifier refuses these statements before any dial, so only this in-crate seam can send one;
//! the integration suites (`tests/sql_pg.rs`, `tests/sql_mysql.rs`) prove the same layer with a
//! writing function the classifier calls `read`.
//!
//! Needs `BMA_TEST_PG_ADMIN_URL` and `BMA_TEST_MYSQL_ADMIN_URL` (a throwaway server's superuser);
//! skipped without them unless `BMA_TEST_SQL_REQUIRED=1`.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};

use bma_types::Code;
use sqlx::mysql::MySqlConnectOptions;
use sqlx::postgres::PgConnectOptions;
use sqlx::{AssertSqlSafe, ConnectOptions};

use super::collect::Budget;
use super::fixture::{self, PASSWORD};
use super::{mysql, pg};

const BUDGET: Budget = Budget {
    max_rows: 10,
    max_bytes: 1 << 20,
    inline_bytes: 1 << 16,
};

fn admin_url(var: &str) -> Option<String> {
    match std::env::var(var) {
        Ok(url) if !url.is_empty() => Some(url),
        _ if std::env::var("BMA_TEST_SQL_REQUIRED").as_deref() == Ok("1") => {
            panic!("{var} is not set and BMA_TEST_SQL_REQUIRED=1")
        }
        _ => None,
    }
}

fn unique(prefix: &str) -> String {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    format!("{prefix}_{}_{n}", std::process::id())
}

const LOOPBACK: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

#[tokio::test]
async fn postgres_read_session_refuses_a_plain_insert() {
    let Some(url) = admin_url("BMA_TEST_PG_ADMIN_URL") else {
        return;
    };
    let options: PgConnectOptions = url.parse().unwrap();
    let mut admin = options.connect().await.unwrap();
    let role = unique("bma_l2");
    for sql in [
        format!("CREATE ROLE {role} LOGIN PASSWORD '{PASSWORD}'"),
        format!("CREATE TABLE {role}_t (n int)"),
        format!("ALTER TABLE {role}_t OWNER TO {role}"),
    ] {
        sqlx::raw_sql(AssertSqlSafe(sql))
            .execute(&mut admin)
            .await
            .unwrap();
    }
    let database = options.get_database().unwrap_or("postgres");
    let target = fixture::target("127.0.0.1", options.get_port(), database, vec![LOOPBACK]);
    let login = fixture::login(&role, PASSWORD);
    let insert = format!("INSERT INTO {role}_t VALUES (1)");
    let read = fixture::session(&target, &login, true);
    let mut session = pg::open(&read).await.unwrap();
    let refusal = pg::run(&mut session, &read, &insert, &[], BUDGET)
        .await
        .unwrap_err();
    assert_eq!(refusal.code, Code::SqlReadOnly, "{refusal:?}");
    assert_eq!(
        refusal.cause.as_deref(),
        Some("25006: read-only transaction")
    );
    let count = format!("SELECT count(*) FROM {role}_t");
    let rows: i64 = sqlx::query_scalar(AssertSqlSafe(count.clone()))
        .fetch_one(&mut admin)
        .await
        .unwrap();
    assert_eq!(rows, 0);
    // The same statement on a write session commits: the role could write all along.
    let write = fixture::session(&target, &login, false);
    let mut session = pg::open(&write).await.unwrap();
    let done = pg::run(&mut session, &write, &insert, &[], BUDGET)
        .await
        .unwrap();
    assert_eq!(done.affected, 1);
}

#[tokio::test]
async fn mysql_read_session_refuses_a_plain_insert_and_ddl() {
    let Some(url) = admin_url("BMA_TEST_MYSQL_ADMIN_URL") else {
        return;
    };
    let options: MySqlConnectOptions = url.parse().unwrap();
    let mut admin = options.connect().await.unwrap();
    let user = unique("bma_l2");
    for sql in [
        format!("CREATE DATABASE {user}_db"),
        format!("CREATE TABLE {user}_db.t (n INT)"),
        format!("CREATE USER '{user}'@'%' IDENTIFIED BY '{PASSWORD}'"),
        format!("GRANT ALL ON {user}_db.* TO '{user}'@'%'"),
    ] {
        sqlx::raw_sql(AssertSqlSafe(sql))
            .execute(&mut admin)
            .await
            .unwrap();
    }
    let database = format!("{user}_db");
    let target = fixture::target("127.0.0.1", options.get_port(), &database, vec![LOOPBACK]);
    let login = fixture::login(&user, PASSWORD);
    let read = fixture::session(&target, &login, true);
    for sql in [
        "INSERT INTO t VALUES (1)",
        "UPDATE t SET n = 2",
        "CREATE TABLE u (n INT)",
        "DROP TABLE t",
    ] {
        let mut session = mysql::open(&read).await.unwrap();
        let refusal = mysql::run(&mut session, &read, sql, &[], BUDGET)
            .await
            .unwrap_err();
        assert_eq!(refusal.code, Code::SqlReadOnly, "{sql}: {refusal:?}");
    }
    let tables: i64 = sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = '{database}'"
    )))
    .fetch_one(&mut admin)
    .await
    .unwrap();
    assert_eq!(tables, 1, "no table was made or dropped");
    let rows: i64 = sqlx::query_scalar(AssertSqlSafe(format!("SELECT COUNT(*) FROM {database}.t")))
        .fetch_one(&mut admin)
        .await
        .unwrap();
    assert_eq!(rows, 0);
}
