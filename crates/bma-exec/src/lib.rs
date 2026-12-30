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
//! | [`capability`] | The request-level check against the place's capability set | 104/23 |
//! | [`presign`], `presign_key`, [`presign_message`] | `s3_presign`: a signed link to one object, nothing dialled | 104/28 |
//! | [`call_build`] | Steps 2 to 6 of an `http` call, for the native executor and the browser core | 104/23 |
//! | [`gate_facts`], [`mcp_body`], [`body_encoding`] | What a gate rule reads about a call, in every place that gates one | 105/05 |
//! | [`form`] | A sealed credential form at call time: plain values admitted, placeholders checked and filled | 104/27 |
//!
//! The browser build (wasm32) compiles only the wire messages, `check`'s pure functions,
//! [`capability`], [`call_build`] and [`form`]: the WebAssembly core (`bma-core-wasm`) parses and answers the same messages.
//!
//! Nothing here has an HTTP client or a resolver of its own: every request goes through
//! `bma_broker::Broker::fetch`, every secret through `bma_resolve::Resolver`.

// Shared with the browser build (104/23): the wire messages, the request checks that need no
// executor, and the request-level capability check.
pub mod body_encoding;
pub mod bulk;
pub mod call_build;
pub mod capability;
pub mod check;
pub mod egress;
mod flags;
pub mod form;
pub mod gate_facts;
pub mod mcp_body;
pub mod message;
mod message_sql;
pub mod presign_message;
pub mod result;
mod result_meta;
mod result_removed;
pub mod schema;
pub mod secret_use;
mod status;
pub mod wire;

// Native only: the executor, its pools, the kinds that dial or spawn, and the resolver's runtime.
#[cfg(not(target_arch = "wasm32"))]
pub mod batch;
#[cfg(not(target_arch = "wasm32"))]
mod batch_decide;
#[cfg(not(target_arch = "wasm32"))]
mod batch_digest;
#[cfg(not(target_arch = "wasm32"))]
pub mod batch_message;
#[cfg(not(target_arch = "wasm32"))]
pub mod batch_record;
#[cfg(not(target_arch = "wasm32"))]
mod batch_run;
#[cfg(not(target_arch = "wasm32"))]
mod batch_step;
#[cfg(not(target_arch = "wasm32"))]
mod egress_route;
#[cfg(not(target_arch = "wasm32"))]
mod executor;
#[cfg(not(target_arch = "wasm32"))]
mod executor_stop;
#[cfg(not(target_arch = "wasm32"))]
mod fair;
#[cfg(not(target_arch = "wasm32"))]
pub mod handle;
#[cfg(not(target_arch = "wasm32"))]
pub mod hooks;
#[cfg(not(target_arch = "wasm32"))]
pub mod http;
#[cfg(not(target_arch = "wasm32"))]
mod http_build;
#[cfg(not(target_arch = "wasm32"))]
mod lanes;
#[cfg(not(target_arch = "wasm32"))]
mod mcp_answer;
#[cfg(not(target_arch = "wasm32"))]
pub mod mcp_http;
#[cfg(not(target_arch = "wasm32"))]
pub mod mcp_session;
#[cfg(not(target_arch = "wasm32"))]
pub mod oauth;
#[cfg(not(target_arch = "wasm32"))]
pub mod output;
#[cfg(not(target_arch = "wasm32"))]
mod owner;
#[cfg(not(target_arch = "wasm32"))]
pub mod placeholder_ref;
#[cfg(not(target_arch = "wasm32"))]
pub mod pointer;
#[cfg(not(target_arch = "wasm32"))]
mod pointer_url;
#[cfg(not(target_arch = "wasm32"))]
pub mod pools;
#[cfg(not(target_arch = "wasm32"))]
pub mod presign;
#[cfg(not(target_arch = "wasm32"))]
mod presign_key;
#[cfg(not(target_arch = "wasm32"))]
pub mod secret;
#[cfg(not(target_arch = "wasm32"))]
pub mod sql;
#[cfg(not(target_arch = "wasm32"))]
pub mod stdio_env;
#[cfg(not(target_arch = "wasm32"))]
pub mod work;

/// The `sql` kind's wire parameters, without the kind (browser build).
#[cfg(target_arch = "wasm32")]
pub mod sql {
    // The value rules run where the kind does: natively.
    #[allow(dead_code)]
    mod params;
    pub use params::{MAX_PARAMS, Param};
}

pub use message::{ExecRequest, Kind, VERSION};
pub use result::{
    BodyResult, ExecFlag, ExecResult, ExecWarning, HttpResult, Removed, RemovedTable, ResultMeta,
    Status,
};

#[cfg(not(target_arch = "wasm32"))]
pub use batch_message::{BatchResult, ExecBatch, Outcome, StepResult};
pub use check::parse;
#[cfg(not(target_arch = "wasm32"))]
pub use executor::{Executor, Parts};
#[cfg(not(target_arch = "wasm32"))]
pub use handle::{HandleOwner, HandleSession, HandleSink, MemoryHandles, Stored};
#[cfg(not(target_arch = "wasm32"))]
pub use hooks::{
    Admission, AllowAll, ApprovalStore, GateCheck, GateInput, GateOutcome, MemoryApprovals,
};
