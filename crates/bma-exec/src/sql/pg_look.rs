//! What a Postgres transaction took away, asked before it commits ([`super::removed`]).
//!
//! Asked of the locks the session holds. Each table a transaction touched is locked to its end, so
//! they name every table something can have gone from, however many the database has, and nothing
//! of what another session does. For each, the server's own counter says how many rows this
//! session deleted. It may hold what ran before in the same session, so it is read before the
//! statement too. What a table was, and its name, a second session says ([`super::pg_before`]).

use std::collections::HashMap;

use bma_broker::Refusal;
use sqlx::postgres::types::Oid;
use sqlx::postgres::{PgConnection, PgRow};
use sqlx::{AssertSqlSafe, Row};

use super::pg_before::{Place, Second, were};
use super::pg_questions::{FAMILY, SO_FAR, TOUCHED};
use super::pg_touched::Touched;
use super::removed::Look;
use super::target::Session;
use super::{errors, pg_settle};
use crate::result::{Removed, RemovedTable};

/// Servers that speak Postgres and are not known to keep its locks and counters.
const UNSEEN: [&str; 5] = ["cockroach", "yugabyte", "-yb-", "greenplum", "redshift"];

/// Whether a server of this `version()` cannot be looked at.
pub(super) fn cannot_see(version: &str) -> bool {
    let version = version.to_ascii_lowercase();
    UNSEEN.iter().any(|name| version.contains(name))
}

/// Whether the server says that it can be looked at.
pub(super) async fn sees(connection: &mut PgConnection) -> bool {
    let rows = sqlx::raw_sql(SO_FAR).fetch_all(connection).await;
    rows.is_ok_and(|rows| so_far(&rows).is_some())
}

/// The rows a session had written and deleted in one table.
#[derive(Clone, Copy, Default)]
pub(super) struct Counts {
    pub written: i64,
    pub deleted: i64,
}

/// What is known before the statement runs.
#[derive(Default)]
pub(super) struct Before {
    counts: HashMap<Oid, Counts>,
    /// The tables the text itself takes rows from, and their size.
    own: HashMap<Oid, i64>,
    /// The tables the text itself may have written anew, and their size.
    pub(super) alters: HashMap<Oid, i64>,
    /// The second session, opened before the statement that will need it takes its locks.
    second: Second,
}

impl Before {
    pub(super) fn so_far(&self, id: Oid) -> Counts {
        self.counts.get(&id).copied().unwrap_or_default()
    }
}

/// Runs `begin`, and reads what is known before the statement runs; `None` when nobody will be able
/// to say what it removes.
///
/// # Errors
///
/// The error of `begin`.
pub(super) async fn begin(
    connection: &mut PgConnection,
    begin: &str,
    session: &Session<'_>,
    look: Option<Look<'_>>,
) -> Result<Option<Before>, sqlx::Error> {
    if let Some(look) = look {
        let both = sqlx::raw_sql(AssertSqlSafe(format!("{begin}; {SO_FAR}")));
        if let Ok(rows) = both.fetch_all(&mut *connection).await {
            let Some(counts) = so_far(&rows) else {
                return Ok(None);
            };
            let own = look.says.own.as_ref().map(|own| &own.table);
            let alters = look.says.alters.as_ref();
            return Ok(Some(Before {
                counts,
                own: family(connection, own).await?,
                alters: family(connection, alters).await?,
                second: match alters {
                    Some(_) => Second::dial(session).await,
                    None => Second::NotYet,
                },
            }));
        }
        // It may have been the question: without it the statement can still run.
        sqlx::raw_sql("ROLLBACK").execute(&mut *connection).await?;
    }
    sqlx::raw_sql(AssertSqlSafe(begin.to_owned()))
        .execute(&mut *connection)
        .await?;
    Ok(None)
}

fn so_far(rows: &[PgRow]) -> Option<HashMap<Oid, Counts>> {
    if !rows.first()?.try_get::<bool, _>("seen").ok()? {
        return None;
    }
    let mut counts = HashMap::new();
    for row in rows {
        if let Some(id) = row.try_get::<Option<Oid>, _>("id").ok()? {
            let written = row.try_get("written").ok()?;
            let deleted = row.try_get("deleted").ok()?;
            counts.insert(id, Counts { written, deleted });
        }
    }
    Some(counts)
}

/// A name the server cannot read is the statement's own error, and is answered as that.
async fn family(
    connection: &mut PgConnection,
    name: Option<&String>,
) -> Result<HashMap<Oid, i64>, sqlx::Error> {
    let mut family = HashMap::new();
    if let Some(name) = name {
        let asked = sqlx::query(FAMILY).bind(name).persistent(false);
        for row in asked.fetch_all(&mut *connection).await? {
            family.insert(row.try_get("id")?, row.try_get("size")?);
        }
    }
    Ok(family)
}

/// What went beyond what `look` and the text itself allow, or `None`: the transaction may commit.
/// `reported` is the number of rows the statement said it took.
///
/// # Errors
///
/// The mapped error of a deferred trigger or constraint that fails now, as it would at the commit,
/// or of a session that cannot go back to before a failed look.
pub(super) async fn beyond(
    connection: &mut PgConnection,
    session: &Session<'_>,
    look: Look<'_>,
    mut before: Before,
    reported: u64,
) -> Result<Option<Removed>, Refusal> {
    let failed = |error: sqlx::Error| errors::statement(&error);
    let settled = pg_settle::settled(connection, &before).await;
    let mut unseen = !settled.map_err(failed)?;
    let mut tables = Vec::new();
    if let Ok(rows) = sqlx::raw_sql(TOUCHED).fetch_all(&mut *connection).await {
        match gone(session, look, &mut before, &rows, reported).await {
            Some((went, all)) => {
                tables = went;
                unseen |= !all;
            }
            None => unseen = true,
        }
    } else {
        sqlx::raw_sql("ROLLBACK TO SAVEPOINT bma_look")
            .execute(&mut *connection)
            .await
            .map_err(failed)?;
        unseen = true;
    }
    Ok(Removed::beyond(tables, unseen, look.agreed))
}

/// What went from the tables of `rows`, and whether that is known to be all; `None` when the answer
/// cannot be read.
async fn gone(
    session: &Session<'_>,
    look: Look<'_>,
    before: &mut Before,
    rows: &[PgRow],
    reported: u64,
) -> Option<(Vec<RemovedTable>, bool)> {
    let mut all: bool = rows.first()?.try_get("seen").ok()?;
    let place = Place::of(rows.first()?)?;
    let mut touched = Vec::new();
    for row in rows {
        if let Some(one) = Touched::read(row, before)? {
            all &= !one.elsewhere;
            touched.push(one);
        }
    }
    // The text's own rows are expected: as many as the statement reports, of the table and those
    // that inherit from it.
    if let Some(own) = &look.says.own {
        let its_own = |one: &Touched| before.own.contains_key(&one.id);
        let family = || touched.iter().filter(|one| its_own(one));
        let took: i64 = family()
            .map(|one| if own.merges { one.written } else { one.deleted })
            .sum();
        // Emptying a table takes its counter back: its rows leave no room for another's.
        let counted = !family().any(|one| one.whole);
        if counted && u64::try_from(took).is_ok_and(|took| took <= reported) {
            touched.retain(|one| !its_own(one));
        }
    }
    touched.retain(|one| one.whole || one.deleted > 0);
    if touched.is_empty() {
        return Some((Vec::new(), all));
    }
    let ids = touched.iter().map(|one| one.id).collect();
    let mut went = Vec::new();
    let second = std::mem::take(&mut before.second);
    match were(session, second, &place, ids).await {
        Some(were) => {
            for one in &touched {
                if let Some(was) = were.get(&one.id) {
                    one.against(was, before.alters.get(&one.id), &mut went);
                }
            }
        }
        None => {
            all = false;
            went.extend(touched.iter().filter_map(Touched::as_it_is));
        }
    }
    Some((went, all))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn servers_not_known_to_count_are_known_by_name() {
        assert!(cannot_see("CockroachDB CCL v25.1.0"));
        assert!(cannot_see("PostgreSQL 15.2-YB-2.25.1.0-b0 on x86_64"));
        assert!(cannot_see(
            "PostgreSQL 8.0.2 on i686-pc-linux-gnu, Redshift 1.0"
        ));
        assert!(!cannot_see("PostgreSQL 18.7 on x86_64-pc-linux-musl"));
    }
}
