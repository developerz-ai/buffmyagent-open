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
//! | [`pools`], [`mcp_session`], [`work`], [`bulk`] | Pools by security scope, drain, cancel, lanes, bulk item binding | 19 |
//! | [`batch`], [`batch_message`], [`batch_record`], [`pointer`] | `exec.batch`: steps, fills, resume | 19 |
//! | [`egress`] | `egress.mode` and the connection's own proxy | 20 |
//!
//! Nothing here has an HTTP client or a resolver of its own: every request goes through
//! `bma_broker::Broker::fetch`, every secret through `bma_resolve::Resolver`.

pub mod batch;
mod batch_decide;
mod batch_digest;
pub mod batch_message;
pub mod batch_record;
mod batch_run;
mod batch_step;
pub mod bulk;
pub mod check;
pub mod egress;
mod executor;
mod executor_stop;
mod fair;
mod flags;
pub mod handle;
pub mod hooks;
pub mod http;
mod http_build;
mod lanes;
mod mcp_answer;
pub mod mcp_http;
pub mod mcp_session;
pub mod message;
pub mod oauth;
pub mod output;
mod owner;
pub mod placeholder_ref;
pub mod pointer;
mod pointer_url;
pub mod pools;
pub mod result;
pub mod schema;
pub mod secret;
pub mod sql;
mod status;
pub mod stdio_env;
pub mod work;

pub use batch_message::{BatchResult, ExecBatch, Outcome, StepResult};
pub use executor::{Executor, Parts, parse};
pub use handle::{HandleOwner, HandleSession, HandleSink, MemoryHandles, Stored};
pub use hooks::{
    Admission, AllowAll, ApprovalStore, GateCheck, GateInput, GateOutcome, MemoryApprovals,
};
pub use message::{ExecRequest, Kind, VERSION};
pub use result::{BodyResult, ExecFlag, ExecResult, ExecWarning, HttpResult, ResultMeta, Status};
