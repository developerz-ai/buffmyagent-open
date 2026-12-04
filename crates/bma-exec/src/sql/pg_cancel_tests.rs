//! The cancel names a session by pid and start: a later session that reuses the pid is never
//! cancelled. Needs `BMA_TEST_PG_ADMIN_URL` (skipped without it, refused under
//! `BMA_TEST_SQL_REQUIRED=1`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use sqlx::ConnectOptions;
use sqlx::postgres::PgConnectOptions;

use super::*;

fn admin() -> Option<PgConnectOptions> {
    match std::env::var("BMA_TEST_PG_ADMIN_URL") {
        Ok(url) if !url.is_empty() => Some(url.parse().unwrap()),
        _ if std::env::var("BMA_TEST_SQL_REQUIRED").as_deref() == Ok("1") => {
            panic!("BMA_TEST_PG_ADMIN_URL is not set and BMA_TEST_SQL_REQUIRED=1")
        }
        _ => None,
    }
}

async fn sleeping(options: &PgConnectOptions) -> (i32, String, tokio::task::JoinHandle<bool>) {
    let mut connection = options.connect().await.unwrap();
    let (pid, started): (i32, String) = sqlx::query_as(
        "SELECT pid, backend_start::text FROM pg_stat_activity WHERE pid = pg_backend_pid()",
    )
    .fetch_one(&mut connection)
    .await
    .unwrap();
    let run = tokio::spawn(async move {
        sqlx::query("SELECT pg_sleep(2)")
            .execute(&mut connection)
            .await
            .is_ok()
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    (pid, started, run)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_is_not_the_one_named_is_never_cancelled() {
    let Some(options) = admin() else {
        eprintln!("skipped: BMA_TEST_PG_ADMIN_URL is not set");
        return;
    };
    // The same pid, another start: the session the cancel was armed for is gone.
    let (pid, _, run) = sleeping(&options).await;
    assert!(cancel(options.clone(), pid, "2000-01-01 00:00:00+00".into()).await);
    assert!(
        run.await.unwrap(),
        "a session that reused the pid was cancelled"
    );
    // The control: pid and start both match, and the statement is cancelled.
    let (pid, started, run) = sleeping(&options).await;
    assert!(cancel(options, pid, started).await);
    assert!(!run.await.unwrap(), "the named session ran on");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_whose_state_is_not_tracked_is_never_confirmed_gone() {
    let Some(options) = admin() else {
        eprintln!("skipped: BMA_TEST_PG_ADMIN_URL is not set");
        return;
    };
    // `track_activities = off`: the server shows `disabled`, running or not.
    let mut connection = options.connect().await.unwrap();
    sqlx::raw_sql("SET track_activities = off")
        .execute(&mut connection)
        .await
        .unwrap();
    let (pid, started): (i32, String) = sqlx::query_as(
        "SELECT pid, backend_start::text FROM pg_stat_activity WHERE pid = pg_backend_pid()",
    )
    .fetch_one(&mut connection)
    .await
    .unwrap();
    let run = tokio::spawn(async move {
        let _ = sqlx::query("SELECT pg_sleep(2)")
            .execute(&mut connection)
            .await;
        // The session stays: only its (untracked) state could tell whether it still runs.
        tokio::time::sleep(Duration::from_secs(2)).await;
        drop(connection);
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let confirmed =
        tokio::time::timeout(Duration::from_secs(1), cancel(options, pid, started)).await;
    assert!(
        !matches!(confirmed, Ok(true)),
        "a state the server does not track was taken as gone"
    );
    let _ = run.await;
}
