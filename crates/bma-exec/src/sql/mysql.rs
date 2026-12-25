//! MySQL through `sqlx` (layers 2 and 3 of step 1). A session dials the screened address and
//! verifies TLS against the bound name (`tls_sni_servername`). Each call is
//! `START TRANSACTION [READ ONLY]`, the caller's text as one prepared statement (binary protocol,
//! bound parameters), then `ROLLBACK` on a read connection or after an error, `COMMIT` on
//! success. `max_execution_time` stops a `SELECT` on the server; the client's timer, which fires
//! first, sends `KILL QUERY` from a second connection for every other statement (an interrupted
//! `SLEEP` returns instead of failing, so the timer is the one that decides).
//!
//! The whole session, from the dial through `COMMIT`, runs inside the call's deadline plus
//! [`GRACE`]: past it the cancel guard runs and the answer is `X_SQL_TIMEOUT`.

use std::sync::Arc;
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

use super::collect::{Budget, Collected};
use super::errors;
use super::guard::{CANCEL_CONNECT, CANCEL_RECHECK, CancelGuard, left, left_ms};
use super::mysql_codec;
use super::target::{Session, Tls};
use crate::result::SqlColumn;

/// The session's `sql_mode`: MySQL 8's default, without `PIPES_AS_CONCAT`,
/// `NO_BACKSLASH_ESCAPES`, `ANSI_QUOTES` or `ANSI`, nor `IGNORE_SPACE`, which the driver turns on
/// and [`super::apart`] counts on being off.
pub(super) const SQL_MODE: &str = "SET SESSION sql_mode = 'ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,\
    NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION'";

/// The server's `max_execution_time` is this much later than the client's timer.
pub const GRACE: Duration = Duration::from_millis(1500);

fn options(session: &Session<'_>, addr: std::net::IpAddr) -> MySqlConnectOptions {
    let target = session.target;
    let ssl = match target.tls(addr) {
        Tls::VerifyFull => MySqlSslMode::VerifyIdentity,
        Tls::Private => MySqlSslMode::Required,
        Tls::Loopback => MySqlSslMode::Preferred,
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

/// A session: the connection, its options (a cancel dials a second connection with them) and
/// its id. Never reused: `sqlx` cannot send `COM_RESET_CONNECTION`, and a reset that cannot run
/// is a failed reset, so the pool closes the session after its call.
pub struct MySession {
    pub(super) conn: MySqlConnection,
    options: MySqlConnectOptions,
    id: u64,
}

/// Opens a session and reads its id.
///
/// # Errors
///
/// The connect refusals, or the mapped error of the id query.
pub async fn open(session: &Session<'_>) -> Result<MySession, Refusal> {
    let (mut conn, options) = connect(session).await?;
    let id: u64 = sqlx::query_scalar("SELECT CONNECTION_ID()")
        .fetch_one(&mut conn)
        .await
        .map_err(|error| errors::statement(&error))?;
    Ok(MySession { conn, options, id })
}

/// Closes the session politely.
pub async fn close(my: MySession) {
    let _ = my.conn.close().await;
}

/// Runs `sql` with `params` in one transaction on `my` and reads the rows `budget` allows.
///
/// # Errors
///
/// The mapped statement error, `X_SQL_TIMEOUT` past the deadline.
pub async fn run(
    my: &mut MySession,
    session: &Session<'_>,
    sql: &str,
    params: &[SqlParam],
    budget: Budget,
) -> Result<Collected, Refusal> {
    let mut arguments = MySqlArguments::default();
    for (index, param) in params.iter().enumerate() {
        mysql_codec::add(&mut arguments, index, param)?;
    }
    // A write is not bounded by `max_execution_time`: a cancel that did not confirm is checked
    // (and cancelled) again before it is forgotten.
    let (again, id) = (my.options.clone(), my.id);
    let recheck: super::guard::Recheck = Arc::new(move || Box::pin(cancel(again.clone(), id)));
    let mut guard = Some(
        CancelGuard::new(cancel(my.options.clone(), my.id), &session.cancels).with_recheck(recheck),
    );
    let work = transaction(&mut my.conn, session, sql, arguments, budget, &mut guard);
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

/// Set up, the statement under the client's timer, the end. `guard` is disarmed once nothing
/// can still run on the server.
async fn transaction(
    connection: &mut MySqlConnection,
    session: &Session<'_>,
    sql: &str,
    arguments: MySqlArguments,
    budget: Budget,
    guard: &mut Option<CancelGuard>,
) -> Result<Collected, Refusal> {
    let failed = |error: sqlx::Error| errors::statement(&error);
    let server_ms = left_ms(session.until) + GRACE.as_millis();
    // MariaDB has no `max_execution_time`: the client's timer still holds there.
    let _ = sqlx::raw_sql(AssertSqlSafe(format!(
        "SET SESSION max_execution_time = {server_ms}"
    )))
    .execute(&mut *connection)
    .await;
    for setup in [
        "SET SESSION innodb_lock_wait_timeout = 5",
        "SET SESSION lock_wait_timeout = 5",
        // The server must read quotes and backslashes as the classifier did: a global
        // `NO_BACKSLASH_ESCAPES` or `ANSI_QUOTES` (or `ANSI`) would end a string literal where
        // the classifier saw it go on. The mode is pinned, the server's default otherwise.
        SQL_MODE,
        // A read session refuses DDL too: `START TRANSACTION READ ONLY` alone does not, since
        // MySQL commits the transaction before a DDL statement and runs it outside. Said in SQL:
        // the variable behind it is `tx_read_only` on MariaDB 10.11 and `transaction_read_only` on
        // MySQL 8. A server that refuses one of these runs nothing of the call.
        if session.read_only {
            "SET SESSION TRANSACTION READ ONLY"
        } else {
            "SET SESSION TRANSACTION READ WRITE"
        },
        if session.read_only {
            "START TRANSACTION READ ONLY"
        } else {
            "START TRANSACTION"
        },
    ] {
        sqlx::raw_sql(setup)
            .execute(&mut *connection)
            .await
            .map_err(failed)?;
    }
    let needles = &session.login.needles;
    let work = execute(connection, sql, arguments, budget, needles);
    match tokio::time::timeout(left(session.until), work).await {
        Ok(Ok(collected)) => {
            let end = if session.read_only {
                "ROLLBACK"
            } else {
                "COMMIT"
            };
            let ended = sqlx::raw_sql(end).execute(&mut *connection).await;
            // The end ran or failed: either way nothing of the call is left to cancel.
            disarm(guard);
            ended.map_err(failed)?;
            Ok(collected)
        }
        Ok(Err(error)) => {
            disarm(guard);
            let _ = sqlx::raw_sql("ROLLBACK").execute(&mut *connection).await;
            Err(failed(error))
        }
        Err(_) => {
            if let Some(guard) = guard.take() {
                guard.fire().await;
            }
            Err(Code::SqlTimeout.into())
        }
    }
}

fn disarm(guard: &mut Option<CancelGuard>) {
    if let Some(guard) = guard.as_mut() {
        guard.disarm();
    }
}

async fn execute(
    connection: &mut MySqlConnection,
    sql: &str,
    arguments: MySqlArguments,
    budget: Budget,
    needles: &bma_broker::Needles,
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
    let mut collected = Collected::new(columns, budget, needles);
    let mut stream = (&mut *connection).fetch_many(statement.query_with(arguments));
    while let Some(item) = stream.try_next().await? {
        match item {
            Either::Left(done) => collected.affected += done.rows_affected(),
            Either::Right(row) => {
                let width = collected.columns.len();
                let values = (0..width)
                    .map(|index| mysql_codec::value(&row, index))
                    .collect();
                if !collected.push(values, needles) {
                    break;
                }
            }
        }
    }
    Ok(collected)
}

/// Stops the statement of session `id` from a second connection with the same options, and
/// asks again every [`CANCEL_RECHECK`] until the server shows `id` running no query. `true` once
/// that is seen; the caller bounds the wait.
async fn cancel(options: MySqlConnectOptions, id: u64) -> bool {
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
