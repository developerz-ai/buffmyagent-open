//! Postgres through `sqlx` (layers 2 and 3 of step 1). A session dials the screened address
//! (`hostaddr`) and verifies TLS against the bound name, with options that read nothing from the
//! process environment ([`super::pg_options`]); a read connection starts with
//! `default_transaction_read_only = on`. Each call is `BEGIN [READ ONLY]` with `SET LOCAL`
//! timeouts, the caller's text as one prepared statement (extended protocol, bound parameters),
//! then `ROLLBACK` on a read connection or after an error, `COMMIT` on success. A session
//! outlives the call in the pool ([`super::pool`]) and is reset with `DISCARD ALL` before reuse.
//!
//! The whole session, from the dial through `COMMIT`, runs inside the call's deadline plus
//! [`GRACE`]: past it the cancel guard runs and the answer is `X_SQL_TIMEOUT`. The server's own
//! `statement_timeout` fires first for the statement. It never covers `COMMIT` (Postgres turns
//! the timer off while it commits, deferred triggers included), so `COMMIT` has only what is
//! left of that client deadline, and a cancel rolls it back.
//!
//! A call dropped mid-statement (a kill, a cancelled request) closes its socket and hands the
//! cancel to the runtime. On Postgres 14 and later the session also checks its client every
//! [`CONNECTION_CHECK`] (`client_connection_check_interval`), so the server ends a statement
//! whose client is gone even if the cancel never arrives.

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
use super::pg_cancel::cancel;
use super::pg_codec::{self, PgParam};
use super::pg_look;
use super::pg_options::options;
use super::target::Session;
use crate::result::{Removed, SqlColumn};

/// The server's own statement timeout fires first; the client's timer is this much later, a
/// backstop that cancels from a second connection.
pub const GRACE: Duration = Duration::from_millis(1500);

/// How often a Postgres 14+ session checks that its client is still there.
pub const CONNECTION_CHECK: &str = "500ms";

/// The first server version with `client_connection_check_interval`.
const CONNECTION_CHECK_SINCE: u32 = 140_000;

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

/// A session the pool holds: the connection, its options (a cancel dials a second connection
/// with them), its backend pid and when that backend started: a pid is reused once the session
/// ends, so a cancel names both.
pub struct PgSession {
    conn: PgConnection,
    options: PgConnectOptions,
    pid: i32,
    started: String,
    /// The server is not known to keep the locks and counters a look asks for.
    unseen: bool,
}

/// Opens a session and reads its pid and start.
///
/// # Errors
///
/// The connect refusals, or the mapped error of the pid query.
pub async fn open(session: &Session<'_>) -> Result<PgSession, Refusal> {
    let (mut conn, options) = connect(session).await?;
    let (pid, started, version): (i32, String, String) = sqlx::query_as(
        "SELECT a.pid, a.backend_start::pg_catalog.text, pg_catalog.version() \
         FROM pg_catalog.pg_stat_activity a \
         WHERE a.pid OPERATOR(pg_catalog.=) pg_catalog.pg_backend_pid()",
    )
    .fetch_one(&mut conn)
    .await
    .map_err(|error| errors::statement(&error))?;
    Ok(PgSession {
        conn,
        options,
        pid,
        started,
        unseen: pg_look::cannot_see(&version),
    })
}

/// `DISCARD ALL` before reuse: session settings, prepared statements, temporary tables, locks
/// and listeners of the last caller are gone. False when it failed: the session is dropped.
pub async fn reset(pg: &mut PgSession) -> bool {
    let reset = sqlx::raw_sql("DISCARD ALL").execute(&mut pg.conn);
    matches!(tokio::time::timeout(RESET_DEADLINE, reset).await, Ok(Ok(_)))
}

/// How long a reset may take.
const RESET_DEADLINE: Duration = Duration::from_secs(2);

/// Runs `sql` with `params` in one transaction on `pg` and reads the rows `budget` allows. An
/// error leaves the session in no known state: the caller drops it.
///
/// # Errors
///
/// The mapped statement error, `X_SQL_TIMEOUT` past the deadline.
pub async fn run(
    pg: &mut PgSession,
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
    let mut guard = Some(CancelGuard::new(
        cancel(pg.options.clone(), pg.pid, pg.started.clone()),
        &session.cancels,
    ));
    let work = transaction(
        (&mut pg.conn, pg.unseen),
        session,
        sql,
        bound,
        budget,
        &mut guard,
    );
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

/// Set up, the statement, the end. `guard` is disarmed once nothing of the call can still run
/// on the server.
async fn transaction(
    (connection, unseen): (&mut PgConnection, bool),
    session: &Session<'_>,
    sql: &str,
    bound: Vec<PgParam>,
    budget: Budget,
    guard: &mut Option<CancelGuard>,
) -> Result<Collected, Refusal> {
    let failed = |error: sqlx::Error| errors::statement(&error);
    let ms = left_ms(session.until);
    let check = if connection
        .server_version_num()
        .is_some_and(|version| version >= CONNECTION_CHECK_SINCE)
    {
        format!("; SET LOCAL client_connection_check_interval = '{CONNECTION_CHECK}'")
    } else {
        String::new()
    };
    let begin = format!(
        "{}; SET LOCAL statement_timeout = {ms}; SET LOCAL lock_timeout = '5s'; \
         SET LOCAL idle_in_transaction_session_timeout = {}{check}",
        if session.read_only {
            "BEGIN READ ONLY"
        } else {
            "BEGIN"
        },
        ms + GRACE.as_millis(),
    );
    let look = session.look.filter(|_| !unseen);
    let before = match pg_look::begin(connection, &begin, session, look).await {
        Ok(before) => before,
        Err(error) => {
            disarm(guard);
            let _ = sqlx::raw_sql("ROLLBACK").execute(&mut *connection).await;
            return Err(failed(error));
        }
    };
    let needles = &session.login.needles;
    if let (Some(look), None) = (session.look, &before)
        && let Some(removed) = Removed::blind(look.agreed)
    {
        disarm(guard);
        let ended = sqlx::raw_sql("ROLLBACK").execute(&mut *connection).await;
        ended.map_err(failed)?;
        return Ok(Collected::undone(removed, budget, needles));
    }
    match execute(connection, sql, bound, budget, session).await {
        Ok(mut collected) => {
            let removed = match (look, before) {
                (Some(look), Some(before)) => {
                    pg_look::beyond(connection, session, look, before, collected.affected).await
                }
                _ => Ok(None),
            };
            let removed = match removed {
                Ok(removed) => removed,
                Err(refusal) => {
                    disarm(guard);
                    let _ = sqlx::raw_sql("ROLLBACK").execute(&mut *connection).await;
                    return Err(refusal);
                }
            };
            let end = if session.read_only || removed.is_some() {
                "ROLLBACK"
            } else {
                "COMMIT"
            };
            let ended = sqlx::raw_sql(end).execute(&mut *connection).await;
            // The end ran or failed: either way nothing of the call is left to cancel.
            disarm(guard);
            ended.map_err(failed)?;
            collected.removed = removed;
            Ok(collected)
        }
        Err(error) => {
            disarm(guard);
            let _ = sqlx::raw_sql("ROLLBACK").execute(&mut *connection).await;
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
    session: &Session<'_>,
) -> Result<Collected, sqlx::Error> {
    let needles = &session.login.needles;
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
    let mut full = false;
    while let Some(item) = stream.try_next().await? {
        match item {
            Either::Left(done) => collected.affected += done.rows_affected(),
            Either::Right(row) => {
                let width = collected.columns.len();
                let values = (0..width)
                    .map(|index| pg_codec::value(&row, index))
                    .collect();
                // A write is read to its end: only there it says how many rows it took.
                full = full || !collected.push(values, needles);
                if full && session.look.is_none() {
                    break;
                }
            }
        }
    }
    Ok(collected)
}
