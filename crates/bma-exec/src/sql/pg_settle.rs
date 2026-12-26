//! Has done now what a Postgres transaction would do at its commit: the triggers that wait for it.
//! A look ([`super::pg_look`]) before that would miss what they do.
//!
//! Such a trigger may put another one in line, or itself. So they are run until a round put nobody
//! in line. A trigger is put in line by a row written to a table that has one that can wait, so a
//! round in which no row was written to such a table was the last. The server's counters say so
//! for the tables this session holds a lock on. Emptying a table takes its counter back, which
//! needs the whole table locked: written to and locked whole, nothing is known.

use std::sync::LazyLock;

use sqlx::postgres::PgConnection;
use sqlx::{AssertSqlSafe, Row};

/// The most rounds. Triggers that go on longer may go on for ever.
const ROUNDS: usize = 8;

/// The rows written to the tables that have a trigger that can wait, and whether one of these is
/// locked whole. Every name is the server's own: the search path is still the database's, for the
/// triggers that follow.
const IN_LINE: &str = "SELECT COALESCE(pg_catalog.sum(w.n), 0)::pg_catalog.int8 AS written, \
    COALESCE(pg_catalog.bool_or(w.whole AND w.n OPERATOR(pg_catalog.>) 0), false) AS unknown \
  FROM (SELECT pg_catalog.bool_or(l.mode OPERATOR(pg_catalog.=) 'AccessExclusiveLock') AS whole, \
      pg_catalog.pg_stat_get_xact_tuples_inserted(l.relation) \
        OPERATOR(pg_catalog.+) pg_catalog.pg_stat_get_xact_tuples_updated(l.relation) \
        OPERATOR(pg_catalog.+) pg_catalog.pg_stat_get_xact_tuples_deleted(l.relation) AS n \
    FROM pg_catalog.pg_locks l \
    WHERE l.pid OPERATOR(pg_catalog.=) pg_catalog.pg_backend_pid() \
      AND l.locktype OPERATOR(pg_catalog.=) 'relation' \
      AND EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t \
        WHERE t.tgrelid OPERATOR(pg_catalog.=) l.relation AND t.tgdeferrable) \
    GROUP BY l.relation) w";

/// One round, in one trip: before, the triggers, after.
static ROUND: LazyLock<String> =
    LazyLock::new(|| format!("{IN_LINE}; SET CONSTRAINTS ALL IMMEDIATE; {IN_LINE}"));

/// Whether nothing waits for the commit any more. `false`: nobody can say.
///
/// # Errors
///
/// The error of a trigger or a constraint that fails now, as it would at the commit.
pub(super) async fn settled(connection: &mut PgConnection) -> Result<bool, sqlx::Error> {
    for _ in 0..ROUNDS {
        let round = sqlx::raw_sql(AssertSqlSafe(ROUND.as_str()));
        let rows = round.fetch_all(&mut *connection).await?;
        let [before, after] = rows.as_slice() else {
            return Ok(false);
        };
        if after.try_get("unknown")? {
            return Ok(false);
        }
        let written = |row: &sqlx::postgres::PgRow| row.try_get::<i64, _>("written");
        if written(before)? == written(after)? {
            return Ok(true);
        }
    }
    Ok(false)
}
