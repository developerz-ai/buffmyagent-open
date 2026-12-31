//! Stdio MCP server hosting on the helper (`105/09`): upstream MCP servers that speak only
//! stdio, run on the person's machine, pinned to exact versions (G9). A stdio connector never
//! runs in our cloud. Everything a server prints is untrusted.
//!
//! | Module | Holds |
//! |---|---|
//! | [`pin`], [`names`] | the pin rules per runner; `X_HELPER_MCP_UNPINNED` |
//! | [`ledger`] | the same version with another integrity is refused |
//! | [`local`] | `stdio.json`: runners on, `binary` directories and pins a person approved here |
//! | [`mode`] | how close a server is kept: its definition's mode or the person's, the closer one |
//! | [`runners`] | `npx`, `uvx`, `docker`, `binary`: resolve, install, launch |
//! | [`env`], [`secret_env`] | a server's environment from nothing; denied names; secrets via `stdio_env` |
//! | [`process`], [`rpc`], [`ring`] | the process (through `bma-proc`), newline JSON-RPC, the stderr ring |
//! | [`pool`], [`place`] | one server per (connection, pin), 16 per enrolment, idle stop, backoff, breaker |
//! | [`gate`], [`digest`], [`tools`] | the gate before a call is written, the server bound into its canonical request; tools and results as data |
//! | `browser` | what the agent reads when full Chrome ended at its socket |
//! | `owner` | whose call it is, before a server starts: the owner, or the team switch (`105/18`) |
//! | [`McpHost`] | the capability: `mcp.resolve`, `mcp.list`, `mcp.call`, `mcp.stop` |
//!
//! Review rule (`105/11`): no field of a tunnel frame reaches a program's path, its first
//! argument or its working directory. Programs come from a local probe of the runner (or a
//! `binary` pin under a directory the person listed here); arguments are arrays, never a shell
//! line; working directories are made by the daemon.
//!
//! What a server may reach is decided in [`reach`], before it starts (`105/12`).

mod allowed;
pub mod approval;
pub mod asked;
mod browser;
pub mod capability;
pub mod command;
pub mod commands;
pub mod config;
pub mod digest;
pub mod env;
mod fault;
pub mod gate;
mod host;
pub mod ledger;
pub mod local;
mod local_write;
pub mod lock;
pub mod message;
pub mod mode;
pub mod names;
mod owner;
pub mod pin;
pub mod place;
pub mod pool;
mod pool_stop;
pub mod process;
pub mod reach;
mod refusals;
pub mod ring;
pub mod rpc;
pub mod runners;
pub mod secret_env;
mod slot;
mod start;
pub mod tools;
pub mod var;

use std::sync::{Arc, OnceLock};

pub use config::{Clock, Config, Person, PoolLimits, SystemClock};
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
