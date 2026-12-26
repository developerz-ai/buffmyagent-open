//! A table a Postgres transaction touched ([`super::pg_look`]), and how something of it went.

use sqlx::Row;
use sqlx::postgres::PgRow;
use sqlx::postgres::types::Oid;

use super::pg_before::Was;
use super::pg_look::Before;
use crate::message::Gone;
use crate::result::RemovedTable;

/// A table, or something else with a name, as it is now.
pub(super) struct Touched {
    pub id: Oid,
    /// It is locked whole, so it may have been dropped or given a new file.
    pub whole: bool,
    /// It was written to, and its rows are not kept by this server.
    pub elsewhere: bool,
    /// The rows this statement deleted.
    pub deleted: i64,
    /// The rows it inserted, changed or deleted.
    pub written: i64,
    /// What it is, its schema and its name; `None` once it was dropped.
    now: Option<(String, String, String)>,
    file: Option<Oid>,
    size: Option<i64>,
    cut: i64,
}

impl Touched {
    /// Reads a row of `TOUCHED`: `Some(None)` where there is nothing to tell, `None` when it cannot
    /// be read. A temporary table is nobody's data.
    pub(super) fn read(row: &PgRow, before: &Before) -> Option<Option<Self>> {
        let Some(id) = row.try_get::<Option<Oid>, _>("id").ok()? else {
            return Some(None);
        };
        if row.try_get::<Option<bool>, _>("temporary").ok()? == Some(true) {
            return Some(None);
        }
        let kind: Option<String> = row.try_get("kind").ok()?;
        let now = match kind {
            Some(kind) => Some((kind, row.try_get("schema").ok()?, row.try_get("name").ok()?)),
            None => None,
        };
        let so_far = before.so_far(id);
        let count = |name: &str| row.try_get::<i64, _>(name).ok();
        Some(Some(Self {
            id,
            whole: row.try_get("whole").ok()?,
            elsewhere: row.try_get::<Option<bool>, _>("elsewhere").ok()? == Some(true),
            deleted: count("deleted")? - so_far.deleted,
            written: count("written")? - so_far.written,
            now,
            file: row.try_get("file").ok()?,
            size: row.try_get("size").ok()?,
            cut: count("cut")?,
        }))
    }

    /// Adds to `went` what it lost against what it `was`. `altered` is its size before a text that
    /// changes its shape: the server may then have written it anew, with every row.
    pub(super) fn against(&self, was: &Was, altered: Option<&i64>, went: &mut Vec<RemovedTable>) {
        let mut add = |how: Gone, rows: Option<u64>| {
            went.push(RemovedTable {
                schema: was.schema.clone(),
                table: was.table.clone(),
                how,
                rows,
            });
        };
        // An empty table can be made a view: the table is gone then too, with all it held. So this
        // hides nothing. Below, each way something can go is told beside the others.
        if self.now.as_ref().map(|(kind, ..)| kind) != Some(&was.kind) {
            return add(Gone::Dropped, None);
        }
        // Writing a table anew counts no row, and leaves it as full as it was.
        let kept =
            altered.is_some_and(|&size| self.written == 0 && (size == 0 || self.size > Some(0)));
        if was.kind == "r" && self.file != Some(was.file) && !kept {
            add(Gone::Emptied, None);
        } else if was.kind == "r" && self.deleted > 0 {
            add(Gone::Deleted, u64::try_from(self.deleted).ok());
        }
        if self.cut > was.cut {
            add(Gone::ColumnsDropped, None);
        }
    }

    /// The rows it lost, under the name it has now: nobody could say what it was.
    pub(super) fn as_it_is(&self) -> Option<RemovedTable> {
        let (kind, schema, table) = self.now.as_ref()?;
        (kind == "r" && self.deleted > 0).then(|| RemovedTable {
            schema: schema.clone(),
            table: table.clone(),
            how: Gone::Deleted,
            rows: u64::try_from(self.deleted).ok(),
        })
    }
}
