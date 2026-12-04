//! A project kill (`Host::stop`) over a SQL statement whose server-side cancel cannot be confirmed: the kill
//! must not answer done. Needs `BMA_TEST_PG_ADMIN_URL` (skipped without it, refused under
//! `BMA_TEST_SQL_REQUIRED=1`).
//!
//! The statement runs as a role made for the test; once it runs the role loses `LOGIN`, so the
//! cancel's own connection is refused and nothing confirms the statement gone. The request
//! itself is dropped at once and its slot freed: only the settled cancel can tell the kill that a
//! statement of that project may still run. Then a kill of another project counts nothing of it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::time::{Duration, Instant};

use bma_capability::{Cancel, Host, KillScope, Shutdown, Stopped};
use bma_daemon::dispatch::handle;
use bma_vault::hpke::Decapsulator;
use serde_json::json;
use sqlx::Connection;
use support::exec::{CONNECTION, PROJECT, sql_exec, sql_login, writers};
use support::{ORG_A, World, frame};

fn admin_url() -> Option<String> {
    match std::env::var("BMA_TEST_PG_ADMIN_URL") {
        Ok(url) if !url.is_empty() => Some(url),
        _ if std::env::var("BMA_TEST_SQL_REQUIRED").as_deref() == Ok("1") => {
            panic!("BMA_TEST_PG_ADMIN_URL is not set and BMA_TEST_SQL_REQUIRED=1")
        }
        _ => {
            eprintln!("skipped: BMA_TEST_PG_ADMIN_URL is not set");
            None
        }
    }
}

/// `(port, database)` of a `postgres://user:password@127.0.0.1:port/db` URL.
fn place(url: &str) -> (u16, String) {
    let rest = url.split_once("://").unwrap().1;
    let (host_port, database) = rest.split_once('@').unwrap().1.split_once('/').unwrap();
    let port = host_port.rsplit_once(':').unwrap().1.parse().unwrap();
    (port, database.split('?').next().unwrap().into())
}

/// The `requests` row of a stop of `scope`.
async fn requests(ctx: &bma_daemon::EnrolmentCtx, scope: KillScope) -> Stopped {
    let rows = ctx.stop(&Shutdown::Kill(scope)).await;
    rows.into_iter()
        .find(|(name, _)| *name == "requests")
        .map(|(_, stopped)| stopped)
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_project_kill_counts_a_statement_it_could_not_confirm_gone() {
    let Some(url) = admin_url() else {
        return;
    };
    let (port, database) = place(&url);
    let mut admin = sqlx::PgConnection::connect(&url).await.unwrap();
    let role = format!("bma_scoped_{}", std::process::id());
    let password = format!("not-a-real-{}-pw", "scoped");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP ROLE IF EXISTS {role}; CREATE ROLE {role} LOGIN PASSWORD '{password}'"
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    let world = World::new();
    let material = world.seed("acme", ORG_A, Vec::new(), Some(&writers()));
    let vault = *material.keys().unwrap().vault.public_key();
    let ctx = world.open("acme");
    // The person's mark, sealed with the enrolment's key through the daemon's trust files.
    let id = CONNECTION.parse().unwrap();
    bma_egress::local::add(&ctx.dirs.enrolment, id, &["127.0.0.1".to_owned()]).unwrap();
    let marker = format!("g_scoped_{}", std::process::id());
    let sql = format!("SELECT count(*) AS {marker} FROM generate_series(1, 100000000000) AS g");
    let item = sql_login(ORG_A, &vault, port, &database, &role, &password);
    let mut body = sql_exec(ORG_A, item, port, &sql, false);
    body["request"]["max_rows"] = json!(1);
    let task = tokio::spawn({
        let ctx = ctx.clone();
        async move { handle(&ctx, frame("exec", body), Cancel::never()).await }
    });
    let running = "SELECT pid FROM pg_stat_activity WHERE state = 'active' AND query LIKE $1 \
                   AND pid <> pg_backend_pid() AND query NOT LIKE '%pg_stat_activity%'";
    let deadline = Instant::now() + Duration::from_secs(60);
    let pid: i32 = loop {
        let found = sqlx::query_scalar(running)
            .bind(format!("%{marker}%"))
            .fetch_optional(&mut admin)
            .await
            .unwrap();
        if let Some(pid) = found {
            break pid;
        }
        assert!(Instant::now() < deadline, "the statement never started");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    // No new session of the role: the cancel's own connection is refused.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("ALTER ROLE {role} NOLOGIN")))
        .execute(&mut admin)
        .await
        .unwrap();

    let killed = requests(&ctx, KillScope::Project(PROJECT.into())).await;
    assert!(
        killed.survivors >= 1,
        "no survivor over an unconfirmed statement: {killed:?}"
    );
    // Another project's kill counts nothing of this one.
    let other = "0192f0c0-2222-7000-8000-0000000000ff";
    let elsewhere = requests(&ctx, KillScope::Project(other.into())).await;
    assert_eq!(elsewhere.survivors, 0, "{elsewhere:?}");

    let _ = tokio::time::timeout(Duration::from_secs(30), task).await;
    sqlx::query("SELECT pg_cancel_backend($1)")
        .bind(pid)
        .execute(&mut admin)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let _ = sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP ROLE {role}")))
        .execute(&mut admin)
        .await;
}
