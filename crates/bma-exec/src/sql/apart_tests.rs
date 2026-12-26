//! A name of the list and the `(` after it, as each dialect reads them. One test asks the server of
//! `BMA_TEST_MYSQL_ADMIN_URL`; it is skipped without one unless `BMA_TEST_SQL_REQUIRED=1`.

use bma_broker::Mode;
use sqlx::mysql::MySqlConnectOptions;
use sqlx::{AssertSqlSafe, ConnectOptions};

use crate::message::Dialect::{self, Mysql, Postgres};
use crate::sql::calls::pure_functions;
use crate::sql::classify::classify_for;
use crate::sql::mysql::SQL_MODE;
use crate::sql::read_only_tests::admin_url;

fn class(dialect: Dialect, sql: &str) -> String {
    classify_for(dialect, sql, Mode::Write).class
}

/// The ways to write a call that MySQL reads as a stored function's.
fn apart(name: &str) -> [String; 8] {
    [
        format!("`{name}`(1)"),
        format!("`{name}` (1)"),
        format!("{name} (1)"),
        format!("{name}\n(1)"),
        format!("{name}/* */(1)"),
        format!("{name}/*!50000*/(1)"),
        format!("{name}-- \n(1)"),
        format!("{name}#\n(1)"),
    ]
}

#[test]
fn mysql_takes_a_listed_name_only_unquoted_and_directly_before_its_parenthesis() {
    for name in pure_functions(Mysql) {
        assert_eq!(class(Mysql, &format!("SELECT {name}(1)")), "read", "{name}");
        for call in apart(name) {
            assert_eq!(class(Mysql, &format!("SELECT {call}")), "unknown", "{call}");
        }
    }
    for (sql, want) in [
        ("SELECT COUNT(*) FROM t", "read"),
        ("SELECT COUNT (*) FROM t", "unknown"),
        ("SELECT CAST (a AS CHAR) FROM t", "unknown"),
        ("SELECT CONVERT (a, CHAR) FROM t", "unknown"),
        ("SELECT EXTRACT (YEAR FROM at) FROM t", "unknown"),
        ("SELECT POSITION ('a' IN b) FROM t", "unknown"),
        ("SELECT SUBSTRING (a FROM 2) FROM t", "unknown"),
        ("SELECT TRIM (BOTH ' ' FROM a) FROM t", "unknown"),
        ("SELECT CEIL (a), FLOOR (b) FROM t", "unknown"),
        ("UPDATE t SET at = now () WHERE id = 1", "unknown"),
        ("UPDATE t SET at = now() WHERE id = 1", "write"),
        // Not calls: a type, a table and its columns.
        ("SELECT CAST(a AS CHAR (10)) FROM t", "read"),
        ("INSERT INTO `date` (id) VALUES (1)", "write"),
        ("INSERT INTO position (id) VALUES (1)", "write"),
    ] {
        assert_eq!(class(Mysql, sql), want, "{sql}");
    }
}

#[test]
fn postgres_reads_a_name_the_same_with_a_space_and_in_quotes() {
    for sql in [
        "SELECT count (*) FROM t",
        "SELECT lower (a), \"lower\"(a), \"lower\" (a) FROM t",
        "SELECT cast (a AS text), substring (a FROM 2) FROM t",
    ] {
        assert_eq!(class(Postgres, sql), "read", "{sql}");
    }
}

#[tokio::test]
async fn mysql_calls_a_stored_function_by_a_name_apart() {
    let Some(url) = admin_url("BMA_TEST_MYSQL_ADMIN_URL") else {
        return;
    };
    let mut db = url
        .parse::<MySqlConnectOptions>()
        .unwrap()
        .connect()
        .await
        .unwrap();
    let database = format!("bma_apart_{}", std::process::id());
    for sql in [
        SQL_MODE.to_owned(),
        "SET GLOBAL log_bin_trust_function_creators = 1".to_owned(),
        format!("CREATE DATABASE {database}"),
        format!("USE {database}"),
        "CREATE FUNCTION `sum`(a INT) RETURNS INT DETERMINISTIC RETURN 4711".to_owned(),
    ] {
        sqlx::raw_sql(AssertSqlSafe(sql))
            .execute(&mut db)
            .await
            .unwrap();
    }
    let mut calls = vec![("sum(1)".to_owned(), 1_i64)];
    calls.extend(apart("sum").map(|call| (call, 4711)));
    for (call, want) in calls {
        let sql = format!("SELECT CAST({call} AS SIGNED)");
        let answer: i64 = sqlx::query_scalar(AssertSqlSafe(sql))
            .fetch_one(&mut db)
            .await
            .unwrap();
        assert_eq!(answer, want, "{call}");
    }
    sqlx::raw_sql(AssertSqlSafe(format!("DROP DATABASE {database}")))
        .execute(&mut db)
        .await
        .unwrap();
}
