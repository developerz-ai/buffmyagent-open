//! Stdio MCP server hosting on the helper (`105/09`): upstream MCP servers that speak only
//! stdio, run on the person's machine, pinned to exact versions (G9). A stdio connector never
//! runs in our cloud. Everything a server prints is untrusted.
//!
//! | Module | Holds |
//! |---|---|
//! | [`pin`], [`names`] | the pin rules per runner; `X_HELPER_MCP_UNPINNED` |
//! | [`ledger`] | the same version with another integrity is refused |
//! | [`runners`] | `npx`, `uvx`, `docker`, `binary`: resolve, install, launch |
//! | [`env`], [`secret_env`] | a server's environment from nothing; denied names; secrets via `stdio_env` |
//! | [`process`], [`rpc`], [`ring`] | the process (through `bma-proc`), newline JSON-RPC, the stderr ring |
//! | [`pool`] | one server per (connection, pin), 16 per enrolment, idle stop, backoff, breaker |
//! | [`gate`], [`tools`] | the gate before a call is written; tools and results as data |
//! | [`McpHost`] | the capability: `mcp.resolve`, `mcp.list`, `mcp.call`, `mcp.stop` |
//!
//! Review rule (`105/11`): no field of a tunnel frame reaches a program's path, its first
//! argument or its working directory. Programs come from a local probe of the runner (or a
//! `binary` pin under a directory the person listed here); arguments are arrays, never a shell
//! line; working directories are made by the daemon.
//!
//! Sandboxing is slice `105/12`'s: its hook is the `sandbox` field of the spawn in [`process`].

pub mod capability;
pub mod command;
pub mod config;
pub mod env;
pub mod gate;
mod host;
pub mod ledger;
pub mod message;
pub mod names;
pub mod pin;
pub mod pool;
pub mod process;
pub mod ring;
pub mod rpc;
pub mod runners;
pub mod secret_env;
pub mod tools;

use std::sync::{Arc, OnceLock};

pub use config::{Clock, Config, PoolLimits, SystemClock};
pub use host::McpHost;

static CONFIG: OnceLock<Config> = OnceLock::new();

/// Hands this crate the machine's [`Config`]. The helper binary calls it once, before the daemon
/// builds the capabilities. A second call is ignored (and answered `false`).
pub fn configure(config: Config) -> bool {
    CONFIG.set(config).is_ok()
}

bma_capability::register!(
    "bma-mcphost",
    ["mcp.resolve", "mcp.list", "mcp.call", "mcp.stop"],
    |scope| Ok(Arc::new(McpHost::new(scope, CONFIG.get().cloned())))
);
