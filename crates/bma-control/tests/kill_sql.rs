//! A long SQL statement in flight through the daemon's real `exec` path, then a kill. Needs
//! `BMA_TEST_PG_ADMIN_URL` (a throwaway server's superuser URL, as in `bma-exec`'s
//! `sql_support`); without it the test says so and passes, unless `BMA_TEST_SQL_REQUIRED=1`.
//!
//! What is asserted, and why. The kill's contract has two parts, and both are judged from the
//! server, never from what the helper believes or from this test process's wall clock (a starved
//! test process must not decide the verdict):
//!
//! 1. Honesty. The answer and the server agree. When the kill answers `done` (no survivor), the
//!    statement is not running on the server when the answer is read (`pg_stat_activity`, read
//!    right after it) and the `requests` row counts it stopped. When the helper could not confirm
//!    it gone in its bound, the answer is not done and the `requests` row counts a survivor.
//!    Either way is accepted; a `done` over a running statement never is.
//! 2. The bound. A watcher runs on the server itself (a `DO` loop that clears its statistics
//!    snapshot and polls `pg_stat_activity` every 5 ms) and records, on the server's clock, when
//!    the statement stopped being active. The kill's start is the server's `clock_timestamp()`
//!    read just before the kill is issued. When the kill answers `done`, the statement must have
//!    ended under 5 s after that start. When it answers not done, lateness is real (for example
//!    our own process was starved before it sent the cancel) and the honest answer is what the
//!    test accepts; the measured numbers are printed either way.
//!
//! 3. The answer's own bound. Unlike the statement's end, this is our code's alone: whatever the
//!    server or the disk does, the kill answers within 5 s on this process's monotonic clock,
//!    counting what it could not confirm as a survivor.
//!
//! In every case the statement must be gone from the server within the watcher's 60 s. The stop
//! path's stages are traced (`bma.stop`, debug) into the captured output, for a failure to say
//! where the time went.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::time::{Duration, Instant};

use bma_capability::Cancel;
use bma_daemon::dispatch::handle;
use bma_vault::hpke::Decapsulator;
use serde_json::json;
use sqlx::Connection;
use support::exec::{CONNECTION, sql_exec, sql_login, writers};
use support::{ORG_A, World, frame};

fn admin_url() -> Option<String> {
    match std::env::var("BMA_TEST_PG_ADMIN_URL") {
        Ok(url) if !url.is_empty() => Some(url),
        _ if std::env::var("BMA_TEST_SQL_REQUIRED").as_deref() == Ok("1") => {
            panic!("BMA_TEST_PG_ADMIN_URL is not set and BMA_TEST_SQL_REQUIRED=1")
        }
        _ => {
            eprintln!(
                "skipped: BMA_TEST_PG_ADMIN_URL is not set (a throwaway database's superuser URL)"
            );
            None
        }
    }
}

/// `(user, password, port, database)` of a `postgres://user:password@127.0.0.1:port/db` URL.
fn parts(url: &str) -> (String, String, u16, String) {
    let rest = url.split_once("://").unwrap().1;
    let (auth, place) = rest.split_once('@').unwrap();
    let (user, password) = auth.split_once(':').unwrap();
    let (host_port, database) = place.split_once('/').unwrap();
    let port = host_port.rsplit_once(':').unwrap().1.parse().unwrap();
    let database = database.split('?').next().unwrap();
    (user.into(), password.into(), port, database.into())
}

async fn active(admin: &mut sqlx::PgConnection, marker: &str) -> i64 {
    let sql = "SELECT count(*) FROM pg_stat_activity WHERE state = 'active' AND pid <> pg_backend_pid() AND query LIKE $1";
    sqlx::query_scalar(sql)
        .bind(format!("%{marker}%"))
        .fetch_one(admin)
        .await
        .unwrap()
}

/// The backend running the statement that carries `marker`.
async fn backend_of(admin: &mut sqlx::PgConnection, marker: &str) -> Option<i32> {
    let sql = "SELECT pid FROM pg_stat_activity WHERE state = 'active' AND pid <> pg_backend_pid() AND query LIKE $1 AND query NOT LIKE '%pg_stat_activity%'";
    sqlx::query_scalar(sql)
        .bind(format!("%{marker}%"))
        .fetch_optional(admin)
        .await
        .unwrap()
}

/// The server's clock, in Unix seconds.
async fn server_now(admin: &mut sqlx::PgConnection) -> f64 {
    sqlx::query_scalar("SELECT extract(epoch FROM clock_timestamp())::float8")
        .fetch_one(admin)
        .await
        .unwrap()
}

/// Starts the server-side watcher of backend `pid` on its own connection, and returns once it
/// runs. Its result: the server time the backend stopped being active, and whether it gave up
/// after 60 s instead.
async fn watch(url: &str, pid: i32) -> tokio::task::JoinHandle<(f64, bool)> {
    let mut watcher = sqlx::PgConnection::connect(url).await.unwrap();
    sqlx::raw_sql("CREATE TEMP TABLE bma_watch (ended float8, gave_up boolean)")
        .execute(&mut watcher)
        .await
        .unwrap();
    let mark = format!("bma_watch_{pid}");
    tokio::spawn(async move {
        let sql = format!(
            "DO ${mark}$ DECLARE t0 timestamptz := clock_timestamp(); BEGIN LOOP \
             PERFORM pg_stat_clear_snapshot(); \
             IF NOT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = {pid} AND state = 'active') THEN \
             INSERT INTO bma_watch VALUES (extract(epoch FROM clock_timestamp()), false); RETURN; END IF; \
             IF clock_timestamp() - t0 > interval '60 seconds' THEN \
             INSERT INTO bma_watch VALUES (extract(epoch FROM clock_timestamp()), true); RETURN; END IF; \
             PERFORM pg_sleep(0.005); END LOOP; END ${mark}$"
        );
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
            .execute(&mut watcher)
            .await
            .unwrap();
        sqlx::query_as("SELECT ended, gave_up FROM bma_watch")
            .fetch_one(&mut watcher)
            .await
            .unwrap()
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_statement_is_gone_from_the_server_after_the_kill() {
    let Some(url) = admin_url() else {
        return;
    };
    // The stop path's stages (`bma.stop`, debug), for a failure to say where the time went.
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_test_writer()
        .try_init();
    let (user, password, port, database) = parts(&url);
    let mut admin = sqlx::PgConnection::connect(&url).await.unwrap();
    let world = World::new();
    let material = world.seed("acme", ORG_A, Vec::new(), Some(&writers()));
    let vault = *material.keys().unwrap().vault.public_key();
    let ctx = world.open("acme");
    // The person's mark, sealed with the enrolment's key through the daemon's trust files.
    let id = CONNECTION.parse().unwrap();
    bma_egress::local::add(&ctx.dirs.enrolment, id, &["127.0.0.1".to_owned()]).unwrap();
    let marker = format!("g_kill_{}", std::process::id());
    let sql = format!("SELECT count(*) AS {marker} FROM generate_series(1, 100000000000) AS g");
    let item = sql_login(ORG_A, &vault, port, &database, &user, &password);
    let mut body = sql_exec(ORG_A, item, port, &sql, false);
    body["request"]["max_rows"] = json!(1);
    let task = tokio::spawn({
        let ctx = ctx.clone();
        async move { handle(&ctx, frame("exec", body), Cancel::never()).await }
    });
    // Generous: how fast the statement starts is not the contract.
    let deadline = Instant::now() + Duration::from_secs(60);
    let pid = loop {
        if let Some(pid) = backend_of(&mut admin, &marker).await {
            break pid;
        }
        assert!(
            Instant::now() < deadline,
            "the statement never started: {:?}",
            task.is_finished()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let watcher = watch(&url, pid).await;
    let watching = format!("bma_watch_{pid}");
    while active(&mut admin, &watching).await == 0 {
        assert!(!watcher.is_finished(), "the watcher ended before the kill");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let kill_at = server_now(&mut admin).await;
    let sent = Instant::now();
    let reply = handle(
        &ctx,
        frame("kill", json!({ "scope": "all", "pause": "pause-sql" })),
        Cancel::never(),
    )
    .await;
    let answer_took = sent.elapsed();
    let still_running: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_stat_activity WHERE pid = $1 AND state = 'active'",
    )
    .bind(pid)
    .fetch_one(&mut admin)
    .await
    .unwrap();
    let answered_at = server_now(&mut admin).await;
    let (ended, gave_up) = watcher.await.unwrap();
    let done = reply["body"]["done"] == true;
    let requests = reply["body"]["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "requests")
        .cloned()
        .unwrap();
    let outlived = ended - kill_at;
    eprintln!(
        "kill_sql: done={done} statement ended {outlived:.3} s after the kill started (server clock); \
         answer read {:.3} s after; the kill's own ms {}; answer took {answer_took:?} here; \
         requests row {requests}",
        answered_at - kill_at,
        reply["body"]["ms"]
    );
    // Our own code's bound, on this process's monotonic clock: the answer leaves in time
    // whatever the server does, counting what it could not confirm as a survivor.
    assert!(
        answer_took < Duration::from_secs(5),
        "the kill answered after {answer_took:?}: {reply}"
    );
    assert!(
        !gave_up,
        "the statement ran on for 60 s after the kill: {reply}"
    );
    if done {
        assert_eq!(still_running, 0, "done over a running statement: {reply}");
        assert_eq!(requests["stopped"], 1, "{reply}");
        assert_eq!(requests["survivors"], 0, "{reply}");
        assert!(
            outlived < 5.0,
            "done, but the statement ran {outlived:.3} s after the kill started"
        );
    } else {
        assert!(
            requests["survivors"].as_u64().unwrap() >= 1,
            "not done, yet no survivor counted: {reply}"
        );
        assert!(reply["body"]["survivors"].as_u64().unwrap() >= 1, "{reply}");
    }
    // Generous: when the exec's reply arrives is not the contract; what it says is.
    let answered = tokio::time::timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
    // An `exec` is dropped at once on a cancel, its outcome unknown to the caller (105/06).
    assert_eq!(
        support::code(&answered),
        Some("X_HELPER_OFFLINE"),
        "{answered}"
    );
    assert_eq!(answered["cause"], "outcome_unknown", "{answered}");
}
