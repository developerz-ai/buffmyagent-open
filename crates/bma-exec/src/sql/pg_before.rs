//! What tables were before a Postgres transaction ([`super::pg_look`]). Asked in a session of its own,
//! to which the transaction has not happened. No other can have changed them: they are locked. So a
//! person reads the name a table had, whatever a function renamed.

use std::collections::HashMap;
use std::time::Duration;

use sqlx::postgres::types::Oid;
use sqlx::postgres::{PgConnection, PgRow};
use sqlx::{Connection, Row};

use super::pg;
use super::pg_questions::WERE;
use super::target::Session;

/// The transaction holds its locks while this is asked, so others wait for it too.
const PATIENCE: Duration = Duration::from_secs(2);

/// The server a session is on, by when it started, and the database.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Place(f64, String);

impl Place {
    pub(super) fn of(row: &PgRow) -> Option<Self> {
        let started = row.try_get("started").ok()?;
        Some(Self(started, row.try_get("database").ok()?))
    }
}

/// A table, or something else that is dropped by its name, before the transaction.
pub(super) struct Was {
    pub kind: String,
    pub schema: String,
    pub table: String,
    pub file: Oid,
    /// How many columns it had lost since it was made.
    pub cut: i64,
}

/// The second session. It is dialed once: others may wait for what the first one holds.
#[derive(Default)]
pub(super) enum Second {
    #[default]
    NotYet,
    Open(Box<PgConnection>),
    Refused,
}

impl Second {
    pub(super) async fn dial(session: &Session<'_>) -> Self {
        match tokio::time::timeout(PATIENCE, pg::connect(session)).await {
            Ok(Ok((connection, _))) => Self::Open(Box::new(connection)),
            _ => Self::Refused,
        }
    }
}

/// What `ids` were, without those that were not there; `None` when nobody can say. The answer has to
/// come from `place`: a pooler may lead a second session to a copy that is behind.
pub(super) async fn were(
    session: &Session<'_>,
    second: Second,
    place: &Place,
    ids: Vec<Oid>,
) -> Option<HashMap<Oid, Was>> {
    let second = match second {
        Second::NotYet => Second::dial(session).await,
        dialed => dialed,
    };
    let Second::Open(mut other) = second else {
        return None;
    };
    let asked = async {
        let rows = sqlx::query(WERE).bind(ids).fetch_all(&mut *other).await;
        let _ = other.close().await;
        rows.ok()
    };
    let rows = tokio::time::timeout(PATIENCE, asked).await.ok()??;
    if Place::of(rows.first()?).as_ref() != Some(place) {
        return None;
    }
    let mut found = HashMap::new();
    for row in &rows {
        let Some(id) = row.try_get::<Option<Oid>, _>("id").ok()? else {
            continue;
        };
        let kind: String = row.try_get("kind").ok()?;
        // A composite type (`c`) holds what every column of it does. Neither an index nor a table's own store
        // of long values holds more than its table.
        if !["r", "p", "m", "v", "f", "S", "c"].contains(&kind.as_str()) {
            continue;
        }
        found.insert(
            id,
            Was {
                kind,
                schema: row.try_get("schema").ok()?,
                table: row.try_get("name").ok()?,
                file: row.try_get("file").ok()?,
                cut: row.try_get("cut").ok()?,
            },
        );
    }
    Some(found)
}
