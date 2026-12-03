//! `update.check`: `{}` in, `{ current, available }` out. Slice 16 fills the answer.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The answer to `update.check`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UpdateCheckResult {
    /// The running helper's version.
    pub current: String,
    /// A newer version on the helper's channel, if any.
    #[serde(default)]
    pub available: Option<String>,
}
