//! The stdio shim: the local MCP server a desktop client launches (`buffmyagent mcp`). It forwards
//! every message to the control plane's `/mcp` and runs no tool itself. It holds no vault key.
//!
//! | Mode | Started by | Token |
//! |---|---|---|
//! | attended, `buffmyagent mcp` | a person's desktop client | the person's `client` token from an OAuth sign-in on this machine, in the OS keystore ([`SignIn`]) |
//! | run, `buffmyagent mcp --run <handle>` | a headless run | none in this process: the daemon forwards with the run's token ([`run_mode`], [`RunHandles`]) |
//!
//! The pieces, each usable alone:
//!
//! - [`serve`]: the stdio loop over [`LineReader`] (newline JSON-RPC, 4 MiB cap), one task per
//!   message, one writer. Protocol lines only on the output.
//! - [`Forwarder`]: one message, one `POST /mcp` through [`App`] (the broker's client, bound to
//!   exactly the app's host), ids kept byte for byte, `tools/list` cached 60 s, one refresh and
//!   one retry on a 401.
//! - [`Credentials`]: where the bearer comes from. [`SignIn`] (attended), [`Fixed`] (a run's, in
//!   the daemon; a test's).
//! - [`login`] and [`logout`]: OAuth 2.1 with PKCE and a loopback redirect ([`Loopback`]).
//! - [`Keystore`]: [`OsKeystore`], [`MemoryKeystore`].
//!
//! No client configuration is ever written: the person pastes the one entry the app's setup guide
//! shows (`{"command": "buffmyagent", "args": ["mcp"]}`), and no URL with a bearer exists anywhere.

pub mod app;
mod cache;
pub mod forward;
pub mod keystore;
pub mod line;
pub mod loopback;
pub mod oauth;
mod pkce;
mod register;
pub mod rpc;
pub mod run_gate;
#[cfg(unix)]
pub mod run_mode;
pub mod serve;
pub mod signed_out;
pub mod signin;
pub mod token;

pub use app::App;
pub use cache::{TOOLS_TTL, ToolsCache};
pub use forward::{Forwarder, Reply};
pub use keystore::{Keystore, MemoryKeystore, OsKeystore};
pub use line::{Line, LineReader, MAX_LINE};
pub use loopback::Loopback;
pub use oauth::{AGENT_SCOPES, OAuth};
pub use run_gate::{Peer, Processes, RunHandle, RunHandles};
pub use serve::{Ended, serve};
pub use signin::{SignIn, SignedOut, is_signed_in, login, logout};
pub use token::{Credentials, Fixed, Token};
