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
