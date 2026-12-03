//! `chunk`: one piece of a large request, and `exec` with `{ xfer }` once every piece arrived.
//! The rules are in [`crate::chunk`].

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// One piece of a transfer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ChunkBody {
    /// The transfer id, chosen by the node.
    #[schemars(regex(pattern = r"^[A-Za-z0-9_-]{1,64}$"))]
    pub xfer: String,
    /// 0 for the first piece, then each next one in order.
    pub seq: u32,
    /// This is the transfer's last piece.
    pub last: bool,
    /// At most 120 KiB of raw bytes, standard base64 with padding.
    #[schemars(length(max = 163_840))]
    pub data_b64: String,
}

/// The answer to `chunk`: the transfer's raw bytes received so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ChunkResult {
    pub received: u64,
}

/// The body of `exec` or `exec.batch` whose request arrived as a transfer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExecXfer {
    #[schemars(regex(pattern = r"^[A-Za-z0-9_-]{1,64}$"))]
    pub xfer: String,
}

/// True for a transfer id: 1 to 64 of `A-Z a-z 0-9 _ -`, the tunnel's id alphabet.
#[must_use]
pub fn is_xfer_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
