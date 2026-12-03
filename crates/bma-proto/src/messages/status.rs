//! `status`: the helper's counters, sent every 60 s. Counts only, never content.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The body of `status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Status {
    pub version: String,
    pub paused: bool,
    pub runs_active: u32,
    pub mcp_active: u32,
    pub handles_bytes: u64,
    pub exec_in_flight: u32,
    /// When the current tunnel came online, epoch milliseconds.
    pub tunnel_since: u64,
}
