//! The broker and approval core for the Chrome extension (104/23), built to WebAssembly.
//!
//! The extension's service worker hands it `ExecRequest` v1 messages and gets `ExecResult` v1
//! back. Host binding, the capability set, the canonical request, the gate and the redactor are
//! the native crates' own code compiled for wasm32 (`bma-broker`'s shared modules, `bma-exec`'s
//! wire modules, `bma-resolve`, `bma-vault`, `bma-approval`, `bma-canon`); the browser's `fetch`
//! is the transport ([`fetch_transport`]). What this build cannot do is declared by the core,
//! in `bma_broker::capability::EXTENSION` and `proto/capabilities.v1.json`, never by the page.
//!
//! The exported surface is [`Core`]: built with the host's callbacks and configuration, it runs
//! one message per call. Nothing exported returns a key or a secret ([`keys`]). Beside it,
//! [`check_host`] is the setup page's host check (104/27), the broker's own parser.
//!
//! Open points, not claimed here:
//!
//! - The extension's content security policy needs `script-src 'self' 'wasm-unsafe-eval'`.
//!   Whether the Chrome Web Store accepts that directive today was searched on 2026-11-23 and
//!   not confirmed; `105/21` confirms it against the live policy page before packaging.
//! - `mcp_http` is in the extension's set but runs on the native executor only so far: its
//!   session and OAuth token custody are not built here yet. The core answers
//!   `X_HELPER_UNSUPPORTED` with cause `kind`.
//! - Redirect mode `manual`, not `error`: see [`fetch_transport`].

#[cfg(target_arch = "wasm32")]
pub mod fetch_transport;
#[cfg(target_arch = "wasm32")]
mod gate;
#[cfg(target_arch = "wasm32")]
pub mod host;
#[cfg(target_arch = "wasm32")]
pub mod host_check;
#[cfg(target_arch = "wasm32")]
pub mod keys;
#[cfg(target_arch = "wasm32")]
mod run;
#[cfg(target_arch = "wasm32")]
mod surface;

#[cfg(target_arch = "wasm32")]
pub use host_check::check_host;
#[cfg(target_arch = "wasm32")]
pub use surface::Core;
#[cfg(target_arch = "wasm32")]
pub(crate) use surface::Inner;
