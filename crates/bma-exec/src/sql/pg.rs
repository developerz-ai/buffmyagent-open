//! Postgres through `sqlx` (layers 2 and 3 of step 1). A session dials the screened address
//! (`hostaddr`) and verifies TLS against the bound name, with options that read nothing from the
//! process environment ([`super::pg_options`]); a read connection starts with
//! `default_transaction_read_only = on`. Each call is `BEGIN [READ ONLY]` with `SET LOCAL`
//! timeouts, the caller's text as one prepared statement (extended protocol, bound parameters),
//! then `ROLLBACK` on a read connection or after an error, `COMMIT` on success.
//!
//! The whole session, from the dial through `COMMIT`, runs inside the call's deadline plus
//! [`GRACE`]: past it the cancel guard runs and the answer is `X_SQL_TIMEOUT`. The server's own
//! `statement_timeout` fires first for the statement. It never covers `COMMIT` (Postgres turns
//! the timer off while it commits, deferred triggers included), so `COMMIT` has only what is
//! left of that client deadline, and a cancel rolls it back.

use std::time::Duration;

use bma_broker::{CONNECT_DEADLINE, Refusal};
use bma_canon::SqlParam;
use bma_types::Code;
use futures_util::TryStreamExt;
use sqlx::postgres::{PgArguments, PgConnectOptions, PgConnection};
use sqlx::{
    Arguments, AssertSqlSafe, Column, Connection, Either, Executor, SqlSafeStr, Statement, TypeInfo,
};

use super::collect::{Budget, Collected};
use super::errors;
use super::guard::{CancelGuard, left, left_ms};
use super::pg_codec::{self, PgParam};
use super::pg_options::options;
use super::target::Session;
use crate::result::SqlColumn;

/// The server's own statement timeout fires first; the client's timer is this much later, a
/// backstop that cancels from a second connection.
pub const GRACE: Duration = Duration::from_millis(1500);

/// Opens a session at the first screened address that answers.
///
/// # Errors
///
/// `X_SQL_CONNECT`, `X_HOST_TLS`, `X_SQL_TIMEOUT` past the deadline.
pub async fn connect(session: &Session<'_>) -> Result<(PgConnection, PgConnectOptions), Refusal> {
    let mut last = Refusal::from(Code::SqlConnect).with_cause("unreachable");
    for addr in &session.target.addrs {
        let options = options(session, *addr)?;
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

/// Runs `sql` with `params` in one transaction and reads the rows `budget` allows.
///
/// # Errors
///
/// The connect refusals, the mapped statement error, `X_SQL_TIMEOUT` past the deadline.
pub async fn run(
    session: &Session<'_>,
    sql: &str,
    params: &[SqlParam],
    budget: Budget,
) -> Result<Collected, Refusal> {
    let bound = params
        .iter()
        .enumerate()
        .map(|(index, param)| pg_codec::param(index, param))
        .collect::<Result<Vec<_>, _>>()?;
    let mut guard = None;
    let work = transaction(session, sql, bound, budget, &mut guard);
    match tokio::time::timeout(left(session.until) + GRACE, work).await {
        Ok(outcome) => outcome,
        Err(_) => {
            if let Some(guard) = guard.take() {
                guard.fire().await;
            }
            Err(Code::SqlTimeout.into())
        }
    }
}

/// The session: connect, set up, the statement, the end. `guard` is armed once the session's
/// pid is known and disarmed once nothing of the call can still run on the server.
async fn transaction(
    session: &Session<'_>,
    sql: &str,
    bound: Vec<PgParam>,
    budget: Budget,
    guard: &mut Option<CancelGuard>,
) -> Result<Collected, Refusal> {
    let (mut connection, options) = connect(session).await?;
    let failed = |error: sqlx::Error| errors::statement(&error);
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut connection)
        .await
        .map_err(failed)?;
    *guard = Some(CancelGuard::new(cancel(options, pid)));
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
    let needles = &session.login.needles;
    match execute(&mut connection, sql, bound, budget, needles).await {
        Ok(collected) => {
            let end = if session.read_only {
                "ROLLBACK"
            } else {
                "COMMIT"
            };
            let ended = sqlx::raw_sql(end).execute(&mut connection).await;
            // The end ran or failed: either way nothing of the call is left to cancel.
            disarm(guard);
            ended.map_err(failed)?;
            let _ = connection.close().await;
            Ok(collected)
        }
        Err(error) => {
            disarm(guard);
            let _ = sqlx::raw_sql("ROLLBACK").execute(&mut connection).await;
            let _ = connection.close().await;
            Err(failed(error))
        }
    }
}

fn disarm(guard: &mut Option<CancelGuard>) {
    if let Some(guard) = guard.as_mut() {
        guard.disarm();
    }
}

async fn execute(
    connection: &mut PgConnection,
    sql: &str,
    bound: Vec<PgParam>,
    budget: Budget,
    needles: &bma_broker::Needles,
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
    let mut collected = Collected::new(columns, budget, needles);
    let mut stream = (&mut *connection).fetch_many(statement.query_with(arguments));
    while let Some(item) = stream.try_next().await? {
        match item {
            Either::Left(done) => collected.affected += done.rows_affected(),
            Either::Right(row) => {
                let width = collected.columns.len();
                let values = (0..width)
                    .map(|index| pg_codec::value(&row, index))
                    .collect();
                if !collected.push(values, needles) {
                    break;
                }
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
