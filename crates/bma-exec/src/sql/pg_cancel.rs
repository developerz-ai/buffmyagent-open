//! The Postgres statement cancel a dropped or overdue call hands to the runtime: it names the
//! session by pid and start, and asks again until the server shows that session idle or gone.

use sqlx::Connection;
use sqlx::postgres::{PgConnectOptions, PgConnection};

use super::guard::{CANCEL_CONNECT, CANCEL_RECHECK};

/// Cancels the statement of session `pid`, started at `started`, from a second connection with
/// the same options, and asks again every [`CANCEL_RECHECK`] until the server shows that session
/// running nothing (a cancel that arrived before the statement started is sent again). Both are
/// matched: once the session ended its pid may belong to another session of the same role, which
/// is never cancelled. `true` once the session is seen idle or gone; the caller bounds the wait.
pub(super) async fn cancel(options: PgConnectOptions, pid: i32, started: String) -> bool {
    let begun = std::time::Instant::now();
    let connect = PgConnection::connect_with(&options);
    let Ok(Ok(mut connection)) = tokio::time::timeout(CANCEL_CONNECT, connect).await else {
        tracing::debug!(target: "bma.stop", ms = begun.elapsed().as_millis(), "sql: cancel could not connect");
        return false;
    };
    tracing::debug!(target: "bma.stop", ms = begun.elapsed().as_millis(), "sql: cancel connected");
    let gone = loop {
        let _ = sqlx::query(
            "SELECT pg_cancel_backend(pid) FROM pg_stat_activity \
             WHERE pid = $1 AND backend_start::text = $2",
        )
        .bind(pid)
        .bind(&started)
        .execute(&mut connection)
        .await;
        tokio::time::sleep(CANCEL_RECHECK).await;
        // No row: the session ended. Only an idle state confirms: a null state (not visible to
        // this role), `disabled` (`track_activities = off`: shown running or not) or any other
        // is not a confirmation. The same role always sees its own sessions.
        let state: Result<Option<Option<String>>, _> = sqlx::query_scalar(
            "SELECT state FROM pg_stat_activity WHERE pid = $1 AND backend_start::text = $2",
        )
        .bind(pid)
        .bind(&started)
        .fetch_optional(&mut connection)
        .await;
        match state {
            Ok(None) => break true,
            Ok(Some(Some(state)))
                if matches!(
                    state.as_str(),
                    "idle" | "idle in transaction" | "idle in transaction (aborted)"
                ) =>
            {
                break true;
            }
            Ok(_) => {}
            Err(_) => break false,
        }
    };
    tracing::debug!(target: "bma.stop", gone, ms = begun.elapsed().as_millis(), "sql: cancel ended");
    let _ = connection.close().await;
    gone
}

#[cfg(test)]
#[path = "pg_cancel_tests.rs"]
mod tests;
