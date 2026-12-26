//! `105/07` "test connection": a superuser role on a read connection gets the warning and the
//! command that prints a narrower role, and the connection still runs read-only. A teammate's
//! probe on the owner's connection is refused while the team switch is off.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod db_support;

use bma_capability::Cancel;
use db_support::sql::{self, Login, admin};
use db_support::{MATE, as_probe, db_probe, host, mark, scope};
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_superuser_on_a_read_connection_is_warned_and_stays_read_only() {
    let Some(mut pg) = admin::pg().await else {
        return;
    };
    let role = sql::unique("bma_super");
    let table = sql::unique("bma_kept");
    pg.exec(&format!(
        "CREATE ROLE {role} LOGIN SUPERUSER PASSWORD '{}'; CREATE TABLE {table} (id int)",
        sql::PASSWORD
    ))
    .await;
    let login = Login {
        host: "127.0.0.1",
        port: pg.port,
        database: &pg.database,
        user: &role,
    };
    let host = host();
    mark(&host);
    let scope = scope(&host);
    let call = sql::request("postgres", "read", &login, "SELECT 1", json!([]), json!({}));
    let report = db_probe(&scope, &as_probe(call.clone(), "postgres"), Cancel::never())
        .await
        .unwrap();
    assert_eq!(report["is_superuser"], true, "{report:?}");
    assert!(
        !report["warnings"].as_array().unwrap().is_empty(),
        "{report:?}"
    );
    assert_eq!(report["role_command"], "buffmyagent db role postgres");
    assert!(!format!("{report:?}").contains(sql::PASSWORD));

    // It does not block: the read runs, a write on the read connection does not.
    let executor = bma_capability::Host::executor(&*host, sql::CONNECTION.parse().unwrap());
    let read = sql::run(&executor, &call).await;
    assert_eq!(sql::code(&read), None, "{read:?}");
    let insert = format!("INSERT INTO {table} VALUES (1)");
    let write = sql::request("postgres", "read", &login, &insert, json!([]), json!({}));
    let refused = sql::run(&executor, &write).await;
    assert_eq!(sql::code(&refused), Some("X_SQL_READ_ONLY"), "{refused:?}");
    assert_eq!(pg.count(&format!("SELECT count(*) FROM {table}")).await, 0);

    // A teammate, switch off: refused before the dial.
    let mut mate = as_probe(call, "postgres");
    mate["actor"]["person"] = json!(MATE);
    mate["id"] = json!(sql::ulid());
    let refused = db_probe(&scope, &mate, Cancel::never()).await.unwrap_err();
    assert_eq!(refused.code.as_str(), "X_SECRET_NOT_GRANTED");
    pg.exec(&format!("DROP TABLE {table}; DROP ROLE {role}"))
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_least_privilege_read_role_gets_no_warning() {
    let Some(mut pg) = admin::pg().await else {
        return;
    };
    let role = sql::unique("bma_reader");
    pg.exec(&format!(
        "CREATE ROLE {role} LOGIN PASSWORD '{}'",
        sql::PASSWORD
    ))
    .await;
    let login = Login {
        host: "127.0.0.1",
        port: pg.port,
        database: &pg.database,
        user: &role,
    };
    let host = host();
    mark(&host);
    let call = sql::request("postgres", "read", &login, "SELECT 1", json!([]), json!({}));
    let report = db_probe(&scope(&host), &as_probe(call, "postgres"), Cancel::never())
        .await
        .unwrap();
    assert_eq!(report["is_superuser"], false, "{report:?}");
    assert!(
        report["warnings"].as_array().unwrap().is_empty(),
        "{report:?}"
    );
    assert!(report.get("role_command").is_none());
    pg.exec(&format!("DROP ROLE {role}")).await;
}

/// A narrower role does not make the server tell more, so the command is not offered for that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_warning_about_the_server_offers_no_other_role() {
    let Some(mut pg) = admin::pg().await else {
        return;
    };
    let role = sql::unique("bma_uncounted");
    pg.exec(&format!(
        "CREATE ROLE {role} LOGIN PASSWORD '{}'; ALTER ROLE {role} SET track_counts = off",
        sql::PASSWORD
    ))
    .await;
    let login = Login {
        host: "127.0.0.1",
        port: pg.port,
        database: &pg.database,
        user: &role,
    };
    let host = host();
    mark(&host);
    let call = sql::request(
        "postgres",
        "write",
        &login,
        "SELECT 1",
        json!([]),
        json!({}),
    );
    let report = db_probe(&scope(&host), &as_probe(call, "postgres"), Cancel::never())
        .await
        .unwrap();
    assert_eq!(report["removals_unseen"], true, "{report:?}");
    assert_eq!(report["warnings"], json!([bma_exec::sql::UNSEEN_WARNING]));
    assert!(report.get("role_command").is_none(), "{report:?}");
    pg.exec(&format!("DROP ROLE {role}")).await;
}
