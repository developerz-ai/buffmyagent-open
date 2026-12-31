//! `db role mysql` on a real server: the statements run unedited (a person piping stdout into
//! `mysql`) fail on the placeholder and create no user, so no published password ever works.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod db_support;

use bma_exec::message::Dialect;
use db_support::sql::{self, admin};
use sqlx::AssertSqlSafe;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_statements_run_unedited_create_no_user() {
    let Some(mut my) = admin::mysql().await else {
        return;
    };
    let roles = bma_dbbridge::roles::roles(Dialect::Mysql).unwrap();
    let user = sql::unique("bma_role");
    let text = roles.statements.replace("agent_read", &user);
    let creates: Vec<&str> = text
        .split(';')
        .map(str::trim)
        .filter(|chunk| chunk.lines().any(|line| line.starts_with("CREATE USER")))
        .collect();
    assert_eq!(creates.len(), 2);
    for statement in creates {
        let ran = sqlx::raw_sql(AssertSqlSafe(statement.to_owned()))
            .execute(&mut my.admin)
            .await;
        assert!(ran.is_err(), "ran: {statement}");
    }
    let made = format!("SELECT count(*) FROM mysql.user WHERE user = '{user}'");
    assert_eq!(my.count(&made).await, 0);
}

/// `mysql --force` runs every statement past an error, and a server that still lets `GRANT`
/// create an account would make a user with no password from a `GRANT` line alone. Every
/// statement carries a placeholder: even with the user already there, no `GRANT` runs unedited.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_force_no_statement_runs_unedited() {
    let Some(mut my) = admin::mysql().await else {
        return;
    };
    let roles = bma_dbbridge::roles::roles(Dialect::Mysql).unwrap();
    let user = sql::unique("bma_force");
    my.exec(&format!(
        "CREATE USER '{user}'@'%' IDENTIFIED BY '{}'",
        sql::PASSWORD
    ))
    .await;
    my.exec("CREATE DATABASE IF NOT EXISTS app").await;
    let text = roles.statements.replace("agent_read", &user);
    let statements: Vec<&str> = text
        .split(';')
        .map(str::trim)
        .filter(|chunk| {
            chunk
                .lines()
                .any(|line| !line.is_empty() && !line.starts_with("--"))
        })
        .collect();
    assert!(statements.len() >= 4, "{statements:?}");
    for statement in statements {
        let ran = sqlx::raw_sql(AssertSqlSafe(statement.to_owned()))
            .execute(&mut my.admin)
            .await;
        assert!(ran.is_err(), "ran unedited: {statement}");
    }
    let granted = format!(
        "SELECT count(*) FROM information_schema.SCHEMA_PRIVILEGES WHERE GRANTEE LIKE '%{user}%'"
    );
    assert_eq!(my.count(&granted).await, 0);
    my.exec(&format!("DROP USER '{user}'@'%'")).await;
}
