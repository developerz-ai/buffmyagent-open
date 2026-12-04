//! `request` for the `sql` kind (slice 10). Part of [`ExecRequest`](crate::ExecRequest) v1:
//! `message.rs` re-exports both types.

use schemars::JsonSchema;
use serde::Deserialize;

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
}
