//! The `sql` kind on Postgres (slice 10), against a real server: `BMA_TEST_PG_ADMIN_URL` names a
//! throwaway server's superuser, and each test makes its own role, table and function. Without
//! it the database tests are skipped (see `sql_support`); the cloud screening test needs none.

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

/// A login role that owns a fresh table `<role>_t`.
async fn owner(db: &mut admin::Pg) -> (String, String) {
    let role = unique("bma_owner");
    let table = format!("{role}_t");
    db.exec(&format!("CREATE ROLE {role} LOGIN PASSWORD '{PASSWORD}'"))
        .await;
    db.exec(&format!("CREATE TABLE {table} (n int)")).await;
    db.exec(&format!("ALTER TABLE {table} OWNER TO {role}"))
        .await;
    (role, table)
}

fn login<'a>(db: &'a admin::Pg, user: &'a str) -> Login<'a> {
    Login {
        host: "127.0.0.1",
        port: db.port,
        database: &db.database,
        user,
    }
}

#[tokio::test]
async fn a_writing_function_fails_inside_the_read_only_transaction() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    // The role owns the table and the function: layer 1 would let it write. Layer 2 stops it.
    let (role, table) = owner(&mut db).await;
    let function = format!("{role}_write");
    db.exec(&format!(
        "CREATE FUNCTION {function}() RETURNS int LANGUAGE sql VOLATILE \
             AS $$ INSERT INTO {table} VALUES (1) RETURNING n $$"
    ))
    .await;
    db.exec(&format!("ALTER FUNCTION {function}() OWNER TO {role}"))
        .await;
    let sql = format!("SELECT {function}()");
    let call = request(
        "postgres",
        "read",
        &login(&db, &role),
        &sql,
        json!([]),
        json!({}),
    );
    let result = run(&helper(), &call).await;
    assert_eq!(code(&result), Some("X_SQL_READ_ONLY"), "{result:?}");
    assert_no_password(&result);
    let rows = db.count(&format!("SELECT count(*) FROM {table}")).await;
    assert_eq!(rows, 0);
}

#[tokio::test]
async fn two_statements_are_refused_and_nothing_runs() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let (role, table) = owner(&mut db).await;
    let sql = format!("SELECT 1; DROP TABLE {table}");
    let call = request(
        "postgres",
        "write",
        &login(&db, &role),
        &sql,
        json!([]),
        json!({}),
    );
    let result = run(&helper(), &call).await;
    assert_eq!(code(&result), Some("X_SQL_MULTI_STATEMENT"), "{result:?}");
    let exists = db
        .count(&format!(
            "SELECT count(*) FROM pg_class WHERE relname = '{table}'"
        ))
        .await;
    assert_eq!(exists, 1, "the table is still there");
}

#[tokio::test]
async fn a_statement_past_the_deadline_is_cancelled_on_the_server() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let (role, _) = owner(&mut db).await;
    let call = request(
        "postgres",
        "read",
        &login(&db, &role),
        "SELECT pg_sleep(60)",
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
            "SELECT count(*) FROM pg_stat_activity WHERE usename = '{role}' \
             AND state = 'active' AND query LIKE '%pg_sleep%'"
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
    let place = Login {
        host: "db.example.com",
        port: 5432,
        database: "app",
        user: "reader",
    };
    let call = request("postgres", "read", &place, "SELECT 1", json!([]), json!({}));
    let result = run(&cloud, &call).await;
    assert_eq!(code(&result), Some("X_HOST_PRIVATE_ADDRESS"), "{result:?}");
    assert_eq!(script.lookups.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(result.timing_ms.dial, 0, "nothing was dialed");
    assert_no_password(&result);
}

#[tokio::test]
async fn rows_come_back_as_json_with_their_types() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let (role, table) = owner(&mut db).await;
    let sql = "SELECT $1::int8 AS i, $2 AS t, 9007199254740993::int8 AS big, \
        1.50::numeric AS d, '\\x0102'::bytea AS b, \
        '2024-01-02 03:04:05.000006+00'::timestamptz AS ts, $3::int IS NULL AS n, \
        '{\"a\": 1}'::jsonb AS j, $4::numeric + 1 AS sum, $5::timestamptz AS at";
    let params = json!([
        { "t": "int8", "v": "42" },
        { "t": "text", "v": "hi" },
        { "t": "null", "v": null },
        { "t": "numeric", "v": "-0.25" },
        { "t": "timestamptz", "v": "2026-01-02T03:04:05.000006Z" },
    ]);
    let call = request(
        "postgres",
        "read",
        &login(&db, &role),
        sql,
        params,
        json!({}),
    );
    let result = run(&helper(), &call).await;
    assert_eq!(code(&result), None, "{result:?}");
    let rows = result.sql.as_ref().unwrap();
    assert_eq!(rows.class, "read");
    assert_eq!(
        rows.rows_inline[0],
        vec![
            json!(42),
            json!("hi"),
            json!("9007199254740993"),
            json!("1.50"),
            json!("AQI"),
            json!("2024-01-02T03:04:05.000006Z"),
            json!(true),
            json!({ "a": 1 }),
            json!("0.75"),
            json!("2026-01-02T03:04:05.000006Z"),
        ]
    );
    assert_eq!(rows.columns[0].kind, "INT8");
    assert!(result.request_hash.is_some());

    // A write connection commits; a cut result says how to page.
    let insert = format!("INSERT INTO {table} SELECT generate_series(1, 5)");
    let call = request(
        "postgres",
        "write",
        &login(&db, &role),
        &insert,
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
        "postgres",
        "read",
        &login(&db, &role),
        &format!("SELECT n FROM {table} ORDER BY n"),
        json!([]),
        json!({}),
    );
    call["request"]["max_rows"] = Value::from(3);
    let result = run(&helper(), &call).await;
    let rows = result.sql.as_ref().unwrap();
    assert_eq!((rows.row_count, rows.truncated), (3, true));
    assert_eq!(rows.next.as_deref(), Some(bma_exec::sql::NEXT_HINT));
    assert_no_password(&result);
}

#[tokio::test]
async fn the_probe_warns_a_read_connection_whose_role_can_write() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let (role, _) = owner(&mut db).await;
    let call = request(
        "postgres",
        "read",
        &login(&db, &role),
        "SELECT 1",
        json!([]),
        json!({}),
    );
    let refused = sql_support::probe(&call).await.unwrap_err();
    assert_eq!(
        refused.code.as_str(),
        "X_BROKER_REQUEST_INVALID",
        "only the dialect"
    );
    let mut call = call;
    call["request"] = json!({ "dialect": "postgres" });
    let report = sql_support::probe(&call).await.unwrap();
    assert!(!report.is_superuser && report.can_write_any, "{report:?}");
    assert_eq!(report.warnings, [bma_exec::sql::WRITE_WARNING]);
    assert!(!report.server_version.is_empty());
}

/// Such a write is asked about every time, so whoever connects the database is told beforehand.
#[tokio::test]
async fn the_probe_says_when_nobody_can_tell_what_a_write_removes() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let (role, _) = owner(&mut db).await;
    let ask = async |db: &admin::Pg, mode: &str| {
        let login = login(db, &role);
        let mut call = request("postgres", mode, &login, "SELECT 1", json!([]), json!({}));
        call["request"] = json!({ "dialect": "postgres" });
        sql_support::probe(&call).await.unwrap()
    };
    let report = ask(&db, "write").await;
    assert!(!report.removals_unseen, "{report:?}");
    assert!(report.warnings.is_empty(), "{report:?}");
    db.exec(&format!("ALTER ROLE {role} SET track_counts = off"))
        .await;
    let report = ask(&db, "write").await;
    assert!(report.removals_unseen, "{report:?}");
    assert_eq!(report.warnings, [bma_exec::sql::UNSEEN_WARNING]);
    // A connection that only reads removes nothing: the fact stands, the advice is another.
    let report = ask(&db, "read").await;
    assert!(report.removals_unseen, "{report:?}");
    assert_eq!(report.warnings, [bma_exec::sql::WRITE_WARNING]);
}

#[tokio::test]
async fn limits_errors_and_calls_hold() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let (role, table) = owner(&mut db).await;
    sql_support::cases::the_byte_budget_cuts_wide_rows(&db, &role).await;
    sql_support::cases::a_statement_error_carries_no_row_data(&db, &role).await;
    sql_support::cases::a_writing_function_on_a_write_connection_is_unknown(&mut db, &role, &table)
        .await;
    let (role, table) = owner(&mut db).await;
    sql_support::cases::commit_runs_inside_the_deadline(&mut db, &role, &table).await;
    let (role, table) = owner(&mut db).await;
    sql_support::cases::a_read_on_a_write_connection_is_read_only(&mut db, &role, &table).await;
    sql_support::cases::string_literals_read_as_classified(&mut db, &role).await;
}
