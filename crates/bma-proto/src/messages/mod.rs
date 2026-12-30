//! The bodies this protocol defines itself, one file per family. Bodies owned by other plans
//! (`exec`, `run.*`, `mcp.*`, ...) live in those plans' files and are only names in the registry.
//!
//! Every body ignores unknown fields: a new field is additive within v1.

mod chunk;
mod hello;
mod ping;
mod secret;
mod status;
mod update;

pub use chunk::{ChunkBody, ChunkResult, ExecXfer, is_xfer_id};
pub use hello::{
    Capabilities, GateSet, Hello, HelloResult, MAX_GATE_COUNTER, ProtoRange, UpdatePrefs,
};
pub use ping::{Empty, PingResult};
pub use secret::SecretEvict;
pub use status::Status;
pub use update::UpdateCheckResult;
