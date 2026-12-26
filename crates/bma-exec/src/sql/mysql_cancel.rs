//! The cancel of a MySQL statement, sent from a second connection ([`super::guard`]).

use sqlx::mysql::{MySqlConnectOptions, MySqlConnection};
use sqlx::{AssertSqlSafe, Connection};

use super::guard::{CANCEL_CONNECT, CANCEL_RECHECK};

/// Stops the statement of session `id` from a second connection with the same options, and
/// asks again every [`CANCEL_RECHECK`] until the server shows `id` running no query. `true` once
/// that is seen; the caller bounds the wait.
pub(super) async fn cancel(options: MySqlConnectOptions, id: u64) -> bool {
    let connect = MySqlConnection::connect_with(&options);
    let Ok(Ok(mut connection)) = tokio::time::timeout(CANCEL_CONNECT, connect).await else {
        return false;
    };
    let gone = loop {
        let _ = sqlx::raw_sql(AssertSqlSafe(format!("KILL QUERY {id}")))
            .execute(&mut connection)
            .await;
        tokio::time::sleep(CANCEL_RECHECK).await;
        let running: Result<i64, _> = sqlx::query_scalar(
            "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE ID = ? AND COMMAND = 'Query'",
        )
        .bind(id)
        .fetch_one(&mut connection)
        .await;
        match running {
            Ok(0) => break true,
            Ok(_) => {}
            Err(_) => break false,
        }
    };
    let _ = connection.close().await;
    gone
}
