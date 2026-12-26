//! The `sql` kind on MySQL (slice 10), against a real server: `BMA_TEST_MYSQL_ADMIN_URL` names a
//! throwaway server's root, and each test makes its own database, user, table and function.
//! Without it the database tests are skipped (see `sql_support`); the cloud screening test needs
//! none.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod sql_support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use bma_broker::Profile;
use serde_json::{Value, json};
use sql_support::{
    Login, PASSWORD, Script, admin, assert_no_password, code, executor, helper, request, run,
    unique,
};

/// A database `<user>_db` with a table `t`, and a user with every privilege on it.
async fn owner(db: &mut admin::My) -> String {
    let user = unique("bma_owner");
    db.exec(&format!("CREATE DATABASE {user}_db")).await;
    db.exec(&format!("CREATE TABLE {user}_db.t (n INT)")).await;
    db.exec(&format!(
        "CREATE USER '{user}'@'%' IDENTIFIED BY '{PASSWORD}'"
    ))
    .await;
    db.exec(&format!("GRANT ALL ON {user}_db.* TO '{user}'@'%'"))
        .await;
    user
}

fn login(db: &admin::My, user: &str) -> (String, u16, String) {
    (user.to_owned(), db.port, format!("{user}_db"))
}

fn place<'a>(parts: &'a (String, u16, String)) -> Login<'a> {
    Login {
        host: "127.0.0.1",
        port: parts.1,
        database: &parts.2,
        user: &parts.0,
    }
}

#[tokio::test]
async fn a_writing_function_fails_inside_the_read_only_transaction() {
    let Some(mut db) = admin::mysql().await else {
        return;
    };
    let user = owner(&mut db).await;
    // The user may write the table: layer 1 would let the function write. Layer 2 stops it.
    db.exec("SET GLOBAL log_bin_trust_function_creators = 1")
        .await;
    db.exec(&format!(
        "CREATE FUNCTION {user}_db.write_func() RETURNS INT MODIFIES SQL DATA \
             BEGIN INSERT INTO {user}_db.t VALUES (1); RETURN 1; END"
    ))
    .await;
    let parts = login(&db, &user);
    let call = request(
        "mysql",
        "read",
        &place(&parts),
        "SELECT write_func()",
        json!([]),
        json!({}),
    );
    let result = run(&helper(), &call).await;
    assert_eq!(code(&result), Some("X_SQL_READ_ONLY"), "{result:?}");
    assert_no_password(&result);
    let rows = db.count(&format!("SELECT COUNT(*) FROM {user}_db.t")).await;
    assert_eq!(rows, 0);
}

#[tokio::test]
async fn two_statements_are_refused_and_nothing_runs() {
    let Some(mut db) = admin::mysql().await else {
        return;
    };
    let user = owner(&mut db).await;
    let parts = login(&db, &user);
    let call = request(
        "mysql",
        "write",
        &place(&parts),
        "SELECT 1; DROP TABLE t",
        json!([]),
        json!({}),
    );
    let result = run(&helper(), &call).await;
    assert_eq!(code(&result), Some("X_SQL_MULTI_STATEMENT"), "{result:?}");
    let exists = db
        .count(&format!(
            "SELECT COUNT(*) FROM information_schema.TABLES \
             WHERE TABLE_SCHEMA = '{user}_db' AND TABLE_NAME = 't'"
        ))
        .await;
    assert_eq!(exists, 1, "the table is still there");
}

#[tokio::test]
async fn a_statement_past_the_deadline_is_killed_on_the_server() {
    let Some(mut db) = admin::mysql().await else {
        return;
    };
    let user = owner(&mut db).await;
    let parts = login(&db, &user);
    let call = request(
        "mysql",
        "read",
        &place(&parts),
        "SELECT SLEEP(60)",
        json!([]),
        json!({ "deadline_ms": 1000 }),
    );
    let started = Instant::now();
    let result = run(&helper(), &call).await;
    assert_eq!(code(&result), Some("X_SQL_TIMEOUT"), "{result:?}");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    let running = db
        .count(&format!(
            "SELECT COUNT(*) FROM information_schema.PROCESSLIST \
             WHERE USER = '{user}' AND COMMAND = 'Query' AND INFO LIKE '%SLEEP%'"
        ))
        .await;
    assert_eq!(running, 0, "no query still running");
}

#[tokio::test]
async fn metadata_address_on_the_cloud_is_refused_before_any_socket() {
    let script = Arc::new(Script::default());
    script.names.lock().unwrap().insert(
        "db.example.com".into(),
        vec!["169.254.169.254".parse().unwrap()],
    );
    let cloud = executor(Profile::Cloud { deny: Vec::new() }, script.clone());
    let target = Login {
        host: "db.example.com",
        port: 3306,
        database: "app",
        user: "reader",
    };
    let call = request("mysql", "read", &target, "SELECT 1", json!([]), json!({}));
    let result = run(&cloud, &call).await;
    assert_eq!(code(&result), Some("X_HOST_PRIVATE_ADDRESS"), "{result:?}");
    assert_eq!(script.lookups.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(result.timing_ms.dial, 0, "nothing was dialed");
    assert_no_password(&result);
}

#[tokio::test]
async fn rows_come_back_as_json_with_their_types() {
    let Some(mut db) = admin::mysql().await else {
        return;
    };
    let user = owner(&mut db).await;
    let parts = login(&db, &user);
    let sql = "SELECT ? AS i, ? AS t, CAST(9007199254740993 AS UNSIGNED) AS big, \
        CAST(1.50 AS DECIMAL(4,2)) AS d, X'0102' AS b, \
        CAST('2024-01-02 03:04:05.000006' AS DATETIME(6)) AS ts, ? IS NULL AS n, \
        CAST(? AS DECIMAL(6,2)) + 1 AS sum";
    let params = json!([
        { "t": "int8", "v": "42" },
        { "t": "text", "v": "hi" },
        { "t": "null", "v": null },
        { "t": "numeric", "v": "-0.25" },
    ]);
    let call = request("mysql", "read", &place(&parts), sql, params, json!({}));
    let result = run(&helper(), &call).await;
    assert_eq!(code(&result), None, "{result:?}");
    let rows = result.sql.as_ref().unwrap();
    assert_eq!(
        rows.rows_inline[0],
        vec![
            json!(42),
            json!("hi"),
            json!("9007199254740993"),
            json!("1.50"),
            json!("AQI"),
            json!("2024-01-02T03:04:05.000006"),
            json!(1),
            json!("0.75"),
        ]
    );

    let call = request(
        "mysql",
        "write",
        &place(&parts),
        "INSERT INTO t VALUES (1), (2), (3), (4), (5)",
        json!([]),
        json!({}),
    );
    let result = run(&helper(), &call).await;
    assert_eq!(
        result.sql.as_ref().map(|s| s.row_count),
        Some(5),
        "{result:?}"
    );
    let mut call = request(
        "mysql",
        "read",
        &place(&parts),
        "SELECT n FROM t ORDER BY n",
        json!([]),
        json!({}),
    );
    call["request"]["max_rows"] = Value::from(3);
    let result = run(&helper(), &call).await;
    let rows = result.sql.as_ref().unwrap();
    assert_eq!((rows.row_count, rows.truncated), (3, true));
    assert_no_password(&result);
    sql_support::cases::mysql_literals_read_as_classified(&mut db, &place(&parts)).await;
}

#[tokio::test]
async fn the_probe_warns_a_read_connection_whose_role_can_write() {
    let Some(mut db) = admin::mysql().await else {
        return;
    };
    let user = owner(&mut db).await;
    let parts = login(&db, &user);
    let call = request(
        "mysql",
        "read",
        &place(&parts),
        "SELECT 1",
        json!([]),
        json!({}),
    );
    let mut call = call;
    call["request"] = json!({ "dialect": "mysql" });
    let report = sql_support::probe(&call).await.unwrap();
    assert!(!report.is_superuser && report.can_write_any, "{report:?}");
    assert!(!report.removals_unseen, "{report:?}");
    assert_eq!(report.warnings, [bma_exec::sql::WRITE_WARNING]);
}

/// Refuses every call and records the class it saw.
#[derive(Default)]
struct Refuse(std::sync::Mutex<Vec<String>>);

impl bma_exec::GateCheck for Refuse {
    fn check(
        &self,
        input: &bma_exec::GateInput<'_>,
    ) -> Result<bma_exec::GateOutcome, bma_broker::Refusal> {
        let class = input.sql_class.unwrap_or_default().to_owned();
        self.0.lock().unwrap().push(class);
        Err(bma_types::Code::HelperApprovalRefused.into())
    }
}

#[tokio::test]
async fn classes_are_refused_or_gated_before_any_dial() {
    let gate = Arc::new(Refuse::default());
    let helper = sql_support::gated(
        Profile::Helper { local_marked: true },
        Arc::default(),
        gate.clone(),
    );
    // Nothing listens on port 9: a call that got past the gate would fail to connect instead.
    let target = Login {
        host: "127.0.0.1",
        port: 9,
        database: "app",
        user: "agent",
    };
    for (mode, sql, want) in [
        ("read", "DELETE FROM t WHERE id = 1", "X_SQL_READ_ONLY"),
        ("read", "GRANT ALL ON *.* TO 'x'@'%'", "X_SQL_READ_ONLY"),
        ("read", "SELEC 1", "X_SQL_UNPARSEABLE"),
        ("write", "GRANT ALL ON *.* TO 'x'@'%'", "X_SQL_DIALECT"),
        ("write", "DROP TABLE t", "X_HELPER_APPROVAL_REFUSED"),
        ("write", "SELEC 1", "X_HELPER_APPROVAL_REFUSED"),
        // The parser cannot see into a function: on a write connection it is gated.
        ("write", "SELECT my_func()", "X_HELPER_APPROVAL_REFUSED"),
    ] {
        let result = run(
            &helper,
            &request("mysql", mode, &target, sql, json!([]), json!({})),
        )
        .await;
        assert_eq!(code(&result), Some(want), "{mode} {sql}: {result:?}");
        assert_eq!(
            result.request_hash.is_some(),
            want == "X_HELPER_APPROVAL_REFUSED"
        );
    }
    // An unparsed statement and a call off the pure list are gated as destructive.
    let seen = gate.0.lock().unwrap().clone();
    assert_eq!(seen, ["destructive", "destructive", "destructive"]);
}
