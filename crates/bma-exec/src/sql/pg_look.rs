//! What a Postgres transaction took away, asked before it commits ([`super::removed`]).
//!
//! Asked of the locks the session holds. Each table a transaction touched is locked to its end, so
//! they name every table something can have gone from, however many the database has, and nothing
//! of what another session does. For each, the server's own counter says how many rows this
//! session deleted. It may hold what ran before in the same session, so it is read before the
//! statement too. A table that is locked whole may have been dropped, given a new file or lost a
//! column: what it was is asked in a second session ([`super::pg_before`]).

use std::collections::{HashMap, HashSet};

use bma_broker::Refusal;
use sqlx::postgres::types::Oid;
use sqlx::postgres::{PgConnection, PgRow};
use sqlx::{AssertSqlSafe, Row};

use super::pg_before::{Touched, replaced};
use super::removed::Look;
use super::target::Session;
use super::{errors, pg_settle};
use crate::message::Gone;
use crate::result::{Removed, RemovedTable};

/// Whether this server counts deletions and keeps a session's locks, for all of a table's rows, and
/// what it counted so far. Every name is the server's own: the search path is still the database's.
/// With Citus a table's rows are on other servers.
const SO_FAR: &str = "SELECT s.seen, t.id, t.deleted FROM \
    (SELECT pg_catalog.current_setting('track_counts') OPERATOR(pg_catalog.=) 'on' \
      AND EXISTS (SELECT 1 FROM pg_catalog.pg_locks l \
        WHERE l.pid OPERATOR(pg_catalog.=) pg_catalog.pg_backend_pid() \
          AND l.relation OPERATOR(pg_catalog.=) 1259::pg_catalog.oid) \
      AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_extension e \
        WHERE e.extname OPERATOR(pg_catalog.=) 'citus'::pg_catalog.name) AS seen) s \
    LEFT JOIN (SELECT c.oid AS id, pg_catalog.pg_stat_get_xact_tuples_deleted(c.oid) AS deleted \
      FROM pg_catalog.pg_class c WHERE c.relkind OPERATOR(pg_catalog.=) 'r' \
        AND pg_catalog.pg_stat_get_xact_tuples_deleted(c.oid) OPERATOR(pg_catalog.>) 0) t ON true";

/// The table `$1` names as the statement will read it, and every table that inherits from it.
const FAMILY: &str = "WITH RECURSIVE family(id) AS ( \
    SELECT pg_catalog.to_regclass($1)::pg_catalog.oid \
    UNION SELECT i.inhrelid FROM pg_catalog.pg_inherits i \
      JOIN family f ON i.inhparent OPERATOR(pg_catalog.=) f.id) \
  SELECT id FROM family WHERE id IS NOT NULL";

/// The tables this transaction touched. Objects under 16384 are the server's own, but for the two
/// that hold large objects (2613 and 2995). Rows of a foreign table, or of one another engine keeps
/// (2 is the server's own), are `elsewhere`. The search path is the server's from here to the end,
/// so nothing of the database stands in for what is asked. A look that fails takes back only itself.
const TOUCHED: &str = "SAVEPOINT bma_look; SET LOCAL search_path = pg_catalog; \
  SELECT l.id, l.whole, c.relkind::text AS kind, c.relpersistence::text AS lasts, \
      n.nspname::text AS schema, c.relname::text AS name, c.relfilenode AS file, \
      c.relkind = 'f' OR (c.relkind IN ('r', 'm') AND c.relam NOT IN (0, 2)) AS elsewhere, \
      (SELECT count(*) FROM pg_attribute a WHERE a.attrelid = l.id AND a.attisdropped) AS cut, \
      coalesce(pg_stat_get_xact_tuples_deleted(l.id), 0) AS deleted \
    FROM (SELECT relation AS id, bool_or(mode = 'AccessExclusiveLock') AS whole FROM pg_locks \
        WHERE pid = pg_backend_pid() AND locktype = 'relation' AND relation >= 16384 \
        GROUP BY relation \
        UNION ALL VALUES (2613::oid, false), (2995::oid, false)) l \
      LEFT JOIN pg_class c ON c.oid = l.id \
      LEFT JOIN pg_namespace n ON n.oid = c.relnamespace";

/// Servers that speak Postgres and are not known to keep its locks and counters.
const UNSEEN: [&str; 5] = ["cockroach", "yugabyte", "-yb-", "greenplum", "redshift"];

/// Whether a server of this `version()` cannot be looked at.
pub(super) fn cannot_see(version: &str) -> bool {
    let version = version.to_ascii_lowercase();
    UNSEEN.iter().any(|name| version.contains(name))
}

/// What is known before the statement runs.
#[derive(Default)]
pub(super) struct Before {
    /// The rows the session had deleted by then, by table.
    deleted: HashMap<Oid, i64>,
    /// The tables the text itself deletes from.
    deletes_from: HashSet<Oid>,
    /// The tables the text itself may have written anew.
    pub(super) alters: HashSet<Oid>,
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
    look: Option<Look<'_>>,
) -> Result<Option<Before>, sqlx::Error> {
    if let Some(look) = look {
        let both = sqlx::raw_sql(AssertSqlSafe(format!("{begin}; {SO_FAR}")));
        if let Ok(rows) = both.fetch_all(&mut *connection).await {
            return match so_far(&rows) {
                Some(deleted) => Ok(Some(Before {
                    deleted,
                    deletes_from: families(connection, &look.says.deletes_from).await?,
                    alters: families(connection, &look.says.alters).await?,
                })),
                None => Ok(None),
            };
        }
        // It may have been the question: without it the statement can still run.
        sqlx::raw_sql("ROLLBACK").execute(&mut *connection).await?;
    }
    sqlx::raw_sql(AssertSqlSafe(begin.to_owned()))
        .execute(&mut *connection)
        .await?;
    Ok(None)
}

fn so_far(rows: &[PgRow]) -> Option<HashMap<Oid, i64>> {
    if !rows.first()?.try_get::<bool, _>("seen").ok()? {
        return None;
    }
    let mut deleted = HashMap::new();
    for row in rows {
        if let Some(id) = row.try_get::<Option<Oid>, _>("id").ok()? {
            deleted.insert(id, row.try_get("deleted").ok()?);
        }
    }
    Some(deleted)
}

/// A name the server cannot read is the statement's own error, and is answered as that.
async fn families(
    connection: &mut PgConnection,
    names: &[String],
) -> Result<HashSet<Oid>, sqlx::Error> {
    let mut ids = HashSet::new();
    for name in names {
        let family = sqlx::query_scalar::<_, Oid>(FAMILY)
            .bind(name)
            .persistent(false);
        ids.extend(family.fetch_all(&mut *connection).await?);
    }
    Ok(ids)
}

/// What went beyond what `look` and the text itself allow, or `None`: the transaction may commit.
///
/// # Errors
///
/// The mapped error of a deferred trigger or constraint that fails now, as it would at the commit,
/// or of a session that cannot go back to before a failed look.
pub(super) async fn beyond(
    connection: &mut PgConnection,
    session: &Session<'_>,
    look: Look<'_>,
    before: &Before,
) -> Result<Option<Removed>, Refusal> {
    let failed = |error: sqlx::Error| errors::statement(&error);
    if !pg_settle::settled(connection).await.map_err(failed)? {
        return Ok(Removed::blind(look.agreed));
    }
    let Ok(rows) = sqlx::raw_sql(TOUCHED).fetch_all(&mut *connection).await else {
        sqlx::raw_sql("ROLLBACK TO SAVEPOINT bma_look")
            .execute(&mut *connection)
            .await
            .map_err(failed)?;
        return Ok(Removed::blind(look.agreed));
    };
    Ok(match gone(session, &rows, before).await {
        Some(tables) => Removed::beyond(tables, look.agreed),
        None => Removed::blind(look.agreed),
    })
}

/// What went from the tables of `rows`; `None` when nobody can say.
async fn gone(session: &Session<'_>, rows: &[PgRow], before: &Before) -> Option<Vec<RemovedTable>> {
    let mut tables = Vec::new();
    let mut whole = Vec::new();
    for row in rows {
        let id: Oid = row.try_get("id").ok()?;
        let kind: Option<String> = row.try_get("kind").ok()?;
        let kind = kind.as_deref();
        if row.try_get::<Option<bool>, _>("elsewhere").ok()? == Some(true) {
            return None;
        }
        if row.try_get::<Option<String>, _>("lasts").ok()?.as_deref() == Some("t") {
            continue;
        }
        let deleted: i64 = row.try_get("deleted").ok()?;
        let deleted = deleted - before.deleted.get(&id).unwrap_or(&0);
        if deleted > 0 && kind == Some("r") && !before.deletes_from.contains(&id) {
            tables.push(RemovedTable {
                schema: row.try_get("schema").ok()?,
                table: row.try_get("name").ok()?,
                how: Gone::Deleted,
                rows: u64::try_from(deleted).ok(),
            });
        }
        if row.try_get("whole").ok()? && matches!(kind, None | Some("r" | "p")) {
            whole.push(Touched {
                id,
                there: kind.is_some(),
                file: row.try_get("file").ok()?,
                cut: row.try_get("cut").ok()?,
            });
        }
    }
    if !whole.is_empty() {
        tables.extend(replaced(session, before, &whole).await?);
    }
    Some(tables)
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
