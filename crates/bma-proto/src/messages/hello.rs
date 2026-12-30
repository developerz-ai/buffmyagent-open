//! `hello`: the helper's first frame after every connect, and the node's `hello.result`.

use bma_types::ItemId;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The protocol versions a helper speaks, inclusive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProtoRange {
    pub min: u32,
    pub max: u32,
}

/// What this helper can run. Each list names what is enabled locally, nothing more.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Capabilities {
    #[serde(default)]
    pub sandbox: Vec<String>,
    #[serde(default)]
    pub adapters: Vec<String>,
    #[serde(default)]
    pub runtimes: Vec<String>,
    #[serde(default)]
    pub mcp_runners: Vec<String>,
    #[serde(default)]
    pub db: Vec<String>,
}

/// 2^53 - 1: the largest counter every JSON reader reads exactly (RFC 7493), and the maximum the
/// schema names.
pub const MAX_GATE_COUNTER: u64 = 9_007_199_254_740_991;

/// The local gate set: its counter and the SHA-256 of its bytes (slice 05).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GateSet {
    #[schemars(range(max = 9_007_199_254_740_991_u64))]
    pub counter: u64,
    #[schemars(regex(pattern = r"^[0-9a-f]{64}$"))]
    pub sha256: String,
}

/// The update channel and whether updates apply on their own (slice 16).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UpdatePrefs {
    pub channel: String,
    pub auto: bool,
}

/// The body of `hello`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Hello {
    pub helper_version: String,
    pub proto: ProtoRange,
    pub platform: String,
    pub arch: String,
    pub capabilities: Capabilities,
    pub paused: bool,
    pub gate_set: GateSet,
    /// The SHA-256 of each pinned approver key, lowercase hex.
    pub approvers: Vec<String>,
    pub update: UpdatePrefs,
}

/// The body of the node's `hello.result`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HelloResult {
    /// The version the node chose from the helper's range.
    pub proto: u32,
    /// Below it the helper answers only `ping`, `kill`, `resume` and `update.check`.
    pub min_helper_version: String,
    /// The node's wall clock, epoch milliseconds.
    pub server_time: u64,
    /// Items revoked while the helper was offline: forget them now.
    #[serde(default)]
    #[schemars(with = "Vec<crate::schema::Uuid>")]
    pub evict: Vec<ItemId>,
    /// Short notices for `doctor`.
    #[serde(default)]
    pub messages: Vec<String>,
}
