//! The executor shared by the cloud sidecar and the desktop helper: [`ExecRequest`] v1 in,
//! [`ExecResult`] v1 out.
//!
//! | Module | Holds | Slice |
//! |---|---|---|
//! | [`message`], [`result`], [`schema`] | The two messages and their JSON Schema (`proto/exec.v1.schema.json`) | 09 |
//! | [`Executor`] | Strict parse, the replay record, dispatch by kind | 09 |
//! | [`http`], [`output`] | The `http` kind, steps 2 to 9, inline bodies and handles | 09 |
//! | [`handle`] | [`HandleSink`] and [`MemoryHandles`] | 09 |
//! | [`hooks`] | [`GateCheck`], [`ApprovalStore`] | 09 |
//! | [`sql`] | The `sql` kind | 10 |
//! | [`mcp_http`], [`oauth`] | Upstream MCP over HTTP, OAuth token custody | 11 |
//! | [`egress`] | `egress.mode` and the connection's own proxy | 20 |
//!
//! Nothing here has an HTTP client or a resolver of its own: every request goes through
//! `bma_broker::Broker::fetch`, every secret through `bma_resolve::Resolver`.

pub mod check;
pub mod egress;
mod executor;
mod flags;
pub mod handle;
pub mod hooks;
pub mod http;
pub mod mcp_http;
pub mod message;
pub mod oauth;
pub mod output;
pub mod placeholder_ref;
pub mod result;
pub mod schema;
pub mod secret;
pub mod sql;
pub mod stdio_env;

pub use executor::{Executor, Parts, parse};
pub use handle::{HandleOwner, HandleSink, MemoryHandles, Stored};
pub use hooks::{AllowAll, ApprovalStore, GateCheck, GateInput, GateOutcome, MemoryApprovals};
pub use message::{ExecRequest, Kind, VERSION};
pub use result::{BodyResult, ExecFlag, ExecResult, ExecWarning, HttpResult, Status};
