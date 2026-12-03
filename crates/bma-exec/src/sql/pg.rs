//! Postgres through `sqlx` (layers 2 and 3 of step 1). A session dials the screened address
//! (`hostaddr`) and verifies TLS against the bound name; a read connection starts with
//! `default_transaction_read_only = on`. Each call is `BEGIN [READ ONLY]` with `SET LOCAL`
//! timeouts, the caller's text as one prepared statement (extended protocol, bound parameters),
//! then `ROLLBACK` on a read connection or after an error, `COMMIT` on success.

use std::time::Duration;

use bma_broker::{CONNECT_DEADLINE, Refusal};
use bma_canon::SqlParam;
use bma_types::Code;
use futures_util::TryStreamExt;
use sqlx::postgres::{PgArguments, PgConnectOptions, PgConnection, PgSslMode};
use sqlx::{
    Arguments, AssertSqlSafe, Column, ConnectOptions, Connection, Either, Executor, SqlSafeStr,
    Statement, TypeInfo,
};

use super::errors;
use super::guard::{CancelGuard, left, left_ms};
use super::pg_codec::{self, PgParam};
use super::rows::Collected;
use super::target::{Session, Tls};
use crate::result::SqlColumn;

/// The server's own statement timeout fires first; the client's timer is this much later, a
/// backstop that cancels from a second connection.
const GRACE: Duration = Duration::from_millis(1500);

fn options(session: &Session<'_>, addr: std::net::IpAddr) -> PgConnectOptions {
    let target = session.target;
    let ssl = match target.tls(addr) {
        Tls::VerifyFull => PgSslMode::VerifyFull,
        Tls::Local => PgSslMode::Prefer,
    };
    let options = PgConnectOptions::new_without_pgpass()
        .host(&target.place.server_name())
        .hostaddr(addr)
        .port(target.place.url.port())
        .username(&session.login.user)
        .password(&session.login.password)
        .database(&target.place.database)
        .ssl_mode(ssl)
        .statement_cache_capacity(0)
        .application_name("buffmyagent")
        .disable_statement_logging();
    if session.read_only {
        options.options([("default_transaction_read_only", "on")])
    } else {
        options
    }
}

/// Opens a session at the first screened address that answers.
///
/// # Errors
///
/// `X_SQL_CONNECT`, `X_HOST_TLS`, `X_SQL_TIMEOUT` past the deadline.
pub async fn connect(session: &Session<'_>) -> Result<(PgConnection, PgConnectOptions), Refusal> {
    let mut last = Refusal::from(Code::SqlConnect).with_cause("unreachable");
    for addr in &session.target.addrs {
        let options = options(session, *addr);
        let budget = CONNECT_DEADLINE.min(left(session.until));
        match tokio::time::timeout(budget, PgConnection::connect_with(&options)).await {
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
    let bound = params
        .iter()
        .enumerate()
        .map(|(index, param)| pg_codec::param(index, param))
        .collect::<Result<Vec<_>, _>>()?;
    let needles = &session.login.needles;
    let (mut connection, options) = connect(session).await?;
    let failed = |error: sqlx::Error| errors::statement(&error, needles);
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut connection)
        .await
        .map_err(failed)?;
    let ms = left_ms(session.until);
    let begin = format!(
        "{}; SET LOCAL statement_timeout = {ms}; SET LOCAL lock_timeout = '5s'; \
         SET LOCAL idle_in_transaction_session_timeout = {}",
        if session.read_only {
            "BEGIN READ ONLY"
        } else {
            "BEGIN"
        },
        ms + GRACE.as_millis(),
    );
    sqlx::raw_sql(AssertSqlSafe(begin))
        .execute(&mut connection)
        .await
        .map_err(failed)?;
    let mut guard = CancelGuard::new(cancel(options, pid));
    let work = execute(&mut connection, sql, bound, max_rows);
    match tokio::time::timeout(left(session.until) + GRACE, work).await {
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
    connection: &mut PgConnection,
    sql: &str,
    bound: Vec<PgParam>,
    max_rows: usize,
) -> Result<Collected, sqlx::Error> {
    let types: Vec<_> = bound.iter().map(|param| param.info.clone()).collect();
    let statement = (&mut *connection)
        .prepare_with(AssertSqlSafe(sql.to_owned()).into_sql_str(), &types)
        .await?;
    let columns: Vec<SqlColumn> = statement
        .columns()
        .iter()
        .map(|column| SqlColumn {
            name: column.name().to_owned(),
            kind: column.type_info().name().to_owned(),
        })
        .collect();
    let mut arguments = PgArguments::default();
    for param in bound {
        arguments.add(param).map_err(sqlx::Error::Encode)?;
    }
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
                        .map(|index| pg_codec::value(&row, index))
                        .collect(),
                );
            }
        }
    }
    Ok(collected)
}

/// Cancels the statement of session `pid` from a second connection with the same options.
async fn cancel(options: PgConnectOptions, pid: i32) {
    if let Ok(mut connection) = PgConnection::connect_with(&options).await {
        let _ = sqlx::query("SELECT pg_cancel_backend($1)")
            .bind(pid)
            .execute(&mut connection)
            .await;
        let _ = connection.close().await;
    }
}
