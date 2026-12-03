//! `ping`: `{}` in, `{ now }` out.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// `{}`: the body of `ping`, `update.check`, and the answer of `secret.evict`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Empty {}

/// The answer to `ping`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PingResult {
    /// The helper's wall clock, epoch milliseconds.
    pub now: u64,
}
