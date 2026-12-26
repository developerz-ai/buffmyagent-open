//! What a rolled back write would have removed. Part of [`ExecResult`](crate::ExecResult) v1:
//! `result.rs` re-exports it, and `sql/removed.rs` fills it.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::message::Gone;

/// What went, or would have: the statement was rolled back.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Removed {
    /// The tables, at most [`MAX_REMOVED`](crate::message::MAX_REMOVED). Their names are the database's text.
    pub tables: Vec<RemovedTable>,
    /// How many more tables there were.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub more: u64,
    /// Nobody can see what went, or whether anything did.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unseen: bool,
    /// The server said that a part could not be rolled back: that part is done.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub kept: bool,
}

/// A table of [`Removed`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemovedTable {
    /// Its schema.
    pub schema: String,
    /// Its name.
    pub table: String,
    /// How it went.
    pub how: Gone,
    /// The rows deleted, where the server counted them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<u64>,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde calls it with a reference
fn is_zero(n: &u64) -> bool {
    *n == 0
}
