//! What the tables a Postgres transaction locked whole were before it ([`super::pg_look`]). Asked in
//! a session of its own, to which the transaction has not happened. No other can have changed them:
//! they are locked.

use std::time::Duration;

use sqlx::postgres::types::Oid;
use sqlx::{Connection, Row};

use super::pg;
use super::pg_look::Before;
use super::target::Session;
use crate::message::Gone;
use crate::result::RemovedTable;

/// The tables, and what else is dropped by its name. Temporary ones are nobody's data.
const BEFORE: &str = "SELECT c.oid AS id, n.nspname::pg_catalog.text AS schema, \
      c.relname::pg_catalog.text AS name, c.relfilenode AS file, \
      (SELECT pg_catalog.count(*) FROM pg_catalog.pg_attribute a \
        WHERE a.attrelid OPERATOR(pg_catalog.=) c.oid AND a.attisdropped) AS cut \
    FROM pg_catalog.pg_class c \
      JOIN pg_catalog.pg_namespace n ON n.oid OPERATOR(pg_catalog.=) c.relnamespace \
    WHERE c.oid OPERATOR(pg_catalog.=) ANY ($1) \
      AND c.relpersistence OPERATOR(pg_catalog.<>) 't' AND c.relkind::pg_catalog.text \
        OPERATOR(pg_catalog.=) ANY (ARRAY['r', 'p', 'm', 'v', 'f', 'S']::pg_catalog.text[])";

/// The transaction holds its locks while this is asked, so others wait for it too.
const PATIENCE: Duration = Duration::from_secs(2);

/// Something the transaction locked whole, as it is now.
pub(super) struct Touched {
    pub id: Oid,
    /// It was not dropped.
    pub there: bool,
    pub file: Option<Oid>,
    /// How many columns it lost since it was made.
    pub cut: i64,
}

/// Which of `touched` were dropped, emptied or lost a column; `None` when nobody can say.
pub(super) async fn replaced(
    session: &Session<'_>,
    before: &Before,
    touched: &[Touched],
) -> Option<Vec<RemovedTable>> {
    let ids: Vec<Oid> = touched.iter().map(|one| one.id).collect();
    let asked = async {
        let (mut other, _) = pg::connect(session).await.ok()?;
        let rows = sqlx::query(BEFORE).bind(ids).fetch_all(&mut other).await;
        let _ = other.close().await;
        rows.ok()
    };
    let rows = tokio::time::timeout(PATIENCE, asked).await.ok()??;
    let mut gone = Vec::new();
    for row in rows {
        let id: Oid = row.try_get("id").ok()?;
        let now = touched.iter().find(|one| one.id == id)?;
        let new_file = now.file != row.try_get("file").ok()?;
        let how = if !now.there {
            Gone::Dropped
        } else if new_file && !before.alters.contains(&id) {
            Gone::Emptied
        } else if now.cut > row.try_get("cut").ok()? {
            Gone::ColumnsDropped
        } else {
            continue;
        };
        gone.push(RemovedTable {
            schema: row.try_get("schema").ok()?,
            table: row.try_get("name").ok()?,
            how,
            rows: None,
        });
    }
    Some(gone)
}
