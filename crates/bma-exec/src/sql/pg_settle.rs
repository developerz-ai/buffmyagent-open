//! Has done now what a Postgres transaction would do at its commit: the triggers that wait for it.
//! A look ([`super::pg_look`]) before that would miss what they do.
//!
//! Such a trigger may put another one in line, or itself. So they are run until a round put nobody
//! in line. A trigger is put in line by a row written to a table that has one that can wait, so a
//! round in which no row was written to such a table was the last. The server's counters say so
//! for the tables this session holds a lock on. Emptying a table takes its counter back, which
//! needs the whole table locked: written to and locked whole, nothing is known.

use std::collections::BTreeMap;

use sqlx::postgres::types::Oid;
use sqlx::postgres::{PgConnection, PgRow};
use sqlx::{Error, Row};

use super::pg_look::Before;
use super::pg_questions::ROUND;

/// The most rounds. Triggers that go on longer may go on for ever.
const ROUNDS: usize = 8;

/// Whether nothing waits for the commit any more. `false`: nobody can say.
///
/// # Errors
///
/// The error of a trigger or a constraint that fails now, as it would at the commit.
pub(super) async fn settled(connection: &mut PgConnection, before: &Before) -> Result<bool, Error> {
    for _ in 0..ROUNDS {
        let rows = sqlx::raw_sql(ROUND).fetch_all(&mut *connection).await?;
        let (mut first, mut last) = (BTreeMap::new(), BTreeMap::new());
        for row in &rows {
            let (after, id, whole, written) = read(row, before)?;
            if after && whole && written > 0 {
                return Ok(false);
            }
            // One that was only read is one that was not touched.
            if written > 0 {
                let round = if after { &mut last } else { &mut first };
                round.insert(id.0, written);
            }
        }
        if first == last {
            return Ok(true);
        }
    }
    Ok(false)
}

fn read(row: &PgRow, before: &Before) -> Result<(bool, Oid, bool, i64), Error> {
    let id: Oid = row.try_get("id")?;
    let written: i64 = row.try_get("written")?;
    Ok((
        row.try_get("turn")?,
        id,
        row.try_get("whole")?,
        written - before.so_far(id).written,
    ))
}
