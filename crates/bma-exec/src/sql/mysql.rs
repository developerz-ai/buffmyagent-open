//! MySQL through `sqlx` (layers 2 and 3 of step 1). A session dials the screened address and
//! verifies TLS against the bound name (`tls_sni_servername`). Each call is
//! `START TRANSACTION [READ ONLY]`, the caller's text as one prepared statement (binary protocol,
//! bound parameters), then `ROLLBACK` on a read connection or after an error, `COMMIT` on
//! success. `max_execution_time` stops a `SELECT` on the server; the client's timer, which fires
//! first, sends `KILL QUERY` from a second connection for every other statement (an interrupted
//! `SLEEP` returns instead of failing, so the timer is the one that decides).

use std::time::Duration;

use bma_broker::{CONNECT_DEADLINE, Refusal};
use bma_canon::SqlParam;
use bma_types::Code;
use futures_util::TryStreamExt;
use sqlx::mysql::{MySqlArguments, MySqlConnectOptions, MySqlConnection, MySqlSslMode};
use sqlx::{
    AssertSqlSafe, Column, ConnectOptions, Connection, Either, Executor, SqlSafeStr, Statement,
    TypeInfo,
};

use super::errors;
use super::guard::{CancelGuard, left, left_ms};
use super::mysql_codec;
use super::rows::Collected;
use super::target::{Session, Tls};
use crate::result::SqlColumn;

/// The server's `max_execution_time` is this much later than the client's timer.
const GRACE: Duration = Duration::from_millis(1500);

fn options(session: &Session<'_>, addr: std::net::IpAddr) -> MySqlConnectOptions {
    let target = session.target;
    let ssl = match target.tls(addr) {
        Tls::VerifyFull => MySqlSslMode::VerifyIdentity,
        Tls::Local => MySqlSslMode::Preferred,
    };
    MySqlConnectOptions::new()
        .host(&addr.to_string())
        .tls_sni_servername(&target.place.server_name())
        .port(target.place.url.port())
        .username(&session.login.user)
        .password(&session.login.password)
        .database(&target.place.database)
        .ssl_mode(ssl)
        .statement_cache_capacity(0)
        .pipes_as_concat(false)
        .disable_statement_logging()
}

/// Opens a session at the first screened address that answers.
///
/// # Errors
///
/// `X_SQL_CONNECT`, `X_HOST_TLS`, `X_SQL_TIMEOUT` past the deadline.
pub async fn connect(
    session: &Session<'_>,
) -> Result<(MySqlConnection, MySqlConnectOptions), Refusal> {
    let mut last = Refusal::from(Code::SqlConnect).with_cause("unreachable");
    for addr in &session.target.addrs {
        let options = options(session, *addr);
        let budget = CONNECT_DEADLINE.min(left(session.until));
        match tokio::time::timeout(budget, MySqlConnection::connect_with(&options)).await {
            Ok(Ok(connection)) => return Ok((connection, options)),
            Ok(Err(sqlx::Error::Io(_))) => {}
            Ok(Err(error)) => return Err(errors::connect(&error)),
            Err(_) => {
                last = Refusal::from(Code::SqlTimeout).with_cause("connecting");
                if left(session.until).is_zero() {
                    break;
                }
            }
        }
    }
    Err(last)
}

/// Runs `sql` with `params` in one transaction and reads at most `max_rows` rows.
///
/// # Errors
///
/// The connect refusals, the mapped statement error, `X_SQL_TIMEOUT` past the deadline.
pub async fn run(
    session: &Session<'_>,
    sql: &str,
    params: &[SqlParam],
    max_rows: usize,
) -> Result<Collected, Refusal> {
    let mut arguments = MySqlArguments::default();
    for (index, param) in params.iter().enumerate() {
        mysql_codec::add(&mut arguments, index, param)?;
    }
    let needles = &session.login.needles;
    let (mut connection, options) = connect(session).await?;
    let failed = |error: sqlx::Error| errors::statement(&error, needles);
    let id: u64 = sqlx::query_scalar("SELECT CONNECTION_ID()")
        .fetch_one(&mut connection)
        .await
        .map_err(failed)?;
    let server_ms = left_ms(session.until) + GRACE.as_millis();
    // MariaDB has no `max_execution_time`: the client's timer still holds there.
    let _ = sqlx::raw_sql(AssertSqlSafe(format!(
        "SET SESSION max_execution_time = {server_ms}"
    )))
    .execute(&mut connection)
    .await;
    for setup in [
        "SET SESSION innodb_lock_wait_timeout = 5",
        "SET SESSION lock_wait_timeout = 5",
        if session.read_only {
            "START TRANSACTION READ ONLY"
        } else {
            "START TRANSACTION"
        },
    ] {
        sqlx::raw_sql(setup)
            .execute(&mut connection)
            .await
            .map_err(failed)?;
    }
    let mut guard = CancelGuard::new(cancel(options, id));
    let work = execute(&mut connection, sql, arguments, max_rows);
    match tokio::time::timeout(left(session.until), work).await {
        Ok(Ok(collected)) => {
            guard.disarm();
            let end = if session.read_only {
                "ROLLBACK"
            } else {
                "COMMIT"
            };
            sqlx::raw_sql(end)
                .execute(&mut connection)
                .await
                .map_err(failed)?;
            let _ = connection.close().await;
            Ok(collected)
        }
        Ok(Err(error)) => {
            guard.disarm();
            let _ = sqlx::raw_sql("ROLLBACK").execute(&mut connection).await;
            let _ = connection.close().await;
            Err(failed(error))
        }
        Err(_) => {
            guard.fire().await;
            Err(Code::SqlTimeout.into())
        }
    }
}

async fn execute(
    connection: &mut MySqlConnection,
    sql: &str,
    arguments: MySqlArguments,
    max_rows: usize,
) -> Result<Collected, sqlx::Error> {
    let statement = (&mut *connection)
        .prepare_with(AssertSqlSafe(sql.to_owned()).into_sql_str(), &[])
        .await?;
    let columns: Vec<SqlColumn> = statement
        .columns()
        .iter()
        .map(|column| SqlColumn {
            name: column.name().to_owned(),
            kind: column.type_info().name().to_owned(),
        })
        .collect();
    let mut collected = Collected {
        columns,
        ..Collected::default()
    };
    let mut stream = (&mut *connection).fetch_many(statement.query_with(arguments));
    while let Some(item) = stream.try_next().await? {
        match item {
            Either::Left(done) => collected.affected += done.rows_affected(),
            Either::Right(row) => {
                if collected.rows.len() == max_rows {
                    collected.truncated = true;
                    break;
                }
                let width = collected.columns.len();
                collected.rows.push(
                    (0..width)
                        .map(|index| mysql_codec::value(&row, index))
                        .collect(),
                );
            }
        }
    }
    Ok(collected)
}

/// Stops the statement of session `id` from a second connection with the same options.
async fn cancel(options: MySqlConnectOptions, id: u64) {
    if let Ok(mut connection) = MySqlConnection::connect_with(&options).await {
        let _ = sqlx::raw_sql(AssertSqlSafe(format!("KILL QUERY {id}")))
            .execute(&mut connection)
            .await;
        let _ = connection.close().await;
    }
}
