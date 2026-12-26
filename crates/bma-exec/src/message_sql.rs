//! `request` for the `sql` kind (slice 10). Part of [`ExecRequest`](crate::ExecRequest) v1:
//! `message.rs` re-exports both types.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The SQL dialects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize, JsonSchema, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Dialect {
    /// PostgreSQL.
    Postgres,
    /// MySQL.
    Mysql,
}

/// `request` for `sql`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SqlRequest {
    /// The dialect.
    pub dialect: Dialect,
    /// The caller's exact text: one statement.
    pub sql: String,
    /// Bound parameters in order, `{ "t": "<type>", "v": "<text>" | null }`: the canonical form.
    #[serde(default)]
    pub params: Vec<crate::sql::Param>,
    /// Default 1000, ceiling 100000.
    #[serde(default)]
    pub max_rows: Option<u64>,
    /// What a person agreed may go with a `write` or `ddl` statement besides what its text says: what
    /// the call's first run answered under `X_SQL_REMOVES`. The gate takes it as `destructive`.
    #[serde(default)]
    pub removes: Option<Removes>,
}

/// The most tables [`Removes`] and a refusal name.
pub const MAX_REMOVED: usize = 64;

/// What may go: the tables the first run named, at most [`MAX_REMOVED`] of them, and
/// [`Removes::unseen`] where it said so. One of the two at least.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Removes {
    /// The tables, each with how it may go. How many rows of it is not held.
    #[serde(default)]
    pub tables: Vec<RemovableTable>,
    /// Whatever goes, for nobody can see it: MySQL, or a server that could not be asked. It allows
    /// nothing where somebody can see.
    #[serde(default)]
    pub unseen: bool,
}

/// A table of [`Removes`].
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemovableTable {
    /// Its schema.
    pub schema: String,
    /// Its name.
    pub table: String,
    /// How it may go.
    pub how: Gone,
}

/// How something of a table went.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Gone {
    /// Rows were deleted.
    Deleted,
    /// Every row went at once, as by `TRUNCATE`.
    Emptied,
    /// The table is not there any more.
    Dropped,
    /// A column is not there any more, with what every row held in it.
    ColumnsDropped,
}

impl Gone {
    /// The name on the wire.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deleted => "deleted",
            Self::Emptied => "emptied",
            Self::Dropped => "dropped",
            Self::ColumnsDropped => "columns_dropped",
        }
    }
}
