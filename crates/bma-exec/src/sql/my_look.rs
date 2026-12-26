//! What a MySQL or `MariaDB` transaction took away, asked before it commits ([`super::removed`]).
//!
//! These servers tell no table. But each statement a session runs is counted by its kind, also inside
//! a trigger or a function. So a `DELETE` or a `REPLACE` that the text does not say is noticed, and
//! what it took is not known.
//!
//! A row that a foreign key takes along is in no counter, and the server shows a login only the keys
//! of tables it may use: one of another database can take rows there, and neither its key nor its
//! rows are told. A foreign key acts on a `DELETE` or a `REPLACE` alone. So nobody can say all that
//! goes with a text that has one ([`unseen_by_its_text`]), and that is known before it runs.
//!
//! The server refuses to drop or empty a table inside a trigger or a function.

use sqlx::mysql::{MySqlConnection, MySqlRow};
use sqlx::{Executor, Row};

use super::removed::Look;
use super::says::Says;
use crate::message::Dialect;
use crate::result::Removed;

/// Whether the text alone tells that nobody will be able to say all that goes with it.
pub(super) fn unseen_by_its_text(dialect: Dialect, says: &Says) -> bool {
    dialect == Dialect::Mysql && says.deletes
}

/// What can be known of a server that speaks MySQL, by its `VERSION()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Server {
    /// It counts what a session runs.
    Counts,
    /// It has no triggers and no stored functions: a write runs what its text says.
    NoCode,
    /// One session is many: a counter tells of one of them.
    Unseen,
}

impl Server {
    pub(super) fn of(version: &str) -> Self {
        let version = version.to_ascii_lowercase();
        let is = |name: &str| version.contains(name);
        if is("planetscale") || is("tidb") {
            Self::NoCode
        } else if is("vitess") {
            Self::Unseen
        } else {
            Self::Counts
        }
    }
}

/// How many statements the session ran so far.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Counted {
    removing: u64,
    all: u64,
}

/// What is known before the statement runs, or `None`: nobody will be able to say what it removes.
/// The counters are the session's, and behind a pooler that may not be this call's alone.
pub(super) async fn before(
    connection: &mut MySqlConnection,
    look: Look<'_>,
    server: Server,
) -> Option<Counted> {
    if server == Server::Unseen || unseen_by_its_text(Dialect::Mysql, look.says) {
        return None;
    }
    match server {
        Server::Counts => counted(connection).await,
        _ => Some(Counted::default()),
    }
}

/// What went beyond what `look` allows, or `None`: the transaction may commit.
pub(super) async fn beyond(
    connection: &mut MySqlConnection,
    look: Look<'_>,
    server: Server,
    before: Counted,
) -> Option<Removed> {
    if server == Server::NoCode {
        return None;
    }
    let after = counted(connection).await.unwrap_or_default();
    let ran = |after: u64, before: u64| after.checked_sub(before);
    // One statement at least, or this is not where it was counted.
    let here = ran(after.all, before.all) >= Some(1);
    if here && ran(after.removing, before.removing) == Some(0) {
        None
    } else {
        Removed::blind(look.agreed)
    }
}

const COUNTERS: &str = "SHOW SESSION STATUS WHERE Variable_name IN ('Com_delete', \
    'Com_delete_multi', 'Com_replace', 'Com_replace_select', 'Com_insert', 'Com_insert_select', \
    'Com_update', 'Com_update_multi', 'Com_select')";

/// `None` when one of the counters is missing: a server that only speaks like MySQL.
pub(super) async fn counted(connection: &mut MySqlConnection) -> Option<Counted> {
    let rows = connection.fetch_all(sqlx::raw_sql(COUNTERS)).await.ok()?;
    let mut counted = Counted::default();
    for row in &rows {
        let name: String = row.try_get_unchecked(0).ok()?;
        let count: u64 = row.try_get_unchecked::<String, _>(1).ok()?.parse().ok()?;
        counted.all += count;
        if name.starts_with("Com_delete") || name.starts_with("Com_replace") {
            counted.removing += count;
        }
    }
    (rows.len() == 9).then_some(counted)
}

/// `ER_WARNING_NOT_COMPLETE_ROLLBACK`.
const NOT_UNDONE: u64 = 1196;

/// Whether the `ROLLBACK` before this left something as the statement made it: a table whose
/// engine has none. Yes, too, when the server does not say.
pub(super) async fn kept(connection: &mut MySqlConnection) -> bool {
    let Ok(warnings) = connection.fetch_all(sqlx::raw_sql("SHOW WARNINGS")).await else {
        return true;
    };
    let code = |row: &MySqlRow| row.try_get_unchecked::<u64, _>(1).ok();
    warnings.iter().any(|row| code(row) == Some(NOT_UNDONE))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_server_can_tell_is_known_by_its_name() {
        for (version, server) in [
            ("8.4.13", Server::Counts),
            ("10.11.20-MariaDB-ubu2204", Server::Counts),
            ("8.0.23-PlanetScale", Server::NoCode),
            ("8.0.11-TiDB-v8.5.1", Server::NoCode),
            ("8.0.34-Vitess", Server::Unseen),
        ] {
            assert_eq!(Server::of(version), server, "{version}");
        }
    }
}
