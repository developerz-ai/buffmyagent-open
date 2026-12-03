//! What a helper can do, one crate per capability, found at link time (`105/06`).
//!
//! The daemon reads a tunnel request's envelope type `t` and hands the body to the capability
//! that registered it. A capability crate implements [`Capability`], submits one
//! [`Registration`] and is linked into the binary: no shared file lists it.
//!
//! ```ignore
//! bma_capability::register!("bma-handles", ["handle.read", "handle.stat"], |scope| {
//!     Ok(std::sync::Arc::new(Handles::open(scope)?))
//! });
//! ```
//!
//! - [`Capability`]: `handle` one message, `shutdown` on exit, kill or eviction, `probe` for the
//!   `hello` and `status` frames.
//! - [`Scope`]: the one enrolment a capability instance serves. Every enrolment builds its own
//!   instances, so nothing is shared between two orgs.
//! - [`Host`]: what the daemon lends a capability: the executor of a connection, the fan-out of a
//!   stop, the pause flag.
//! - [`Cancel`]: the request went away (the tunnel dropped it, the kill switch fired).
//!
//! Review rule (`105/11`): no field of a tunnel frame may reach a spawned program's path, its
//! first argument or its working directory. A capability takes those from this machine only.

mod cancel;
mod host;
mod registry;

use std::future::Future;
use std::pin::Pin;

pub use bma_broker::Refusal;
pub use cancel::{Cancel, CancelSource};
pub use host::{Dirs, Host, Scope};
pub use registry::{Built, Registration, Unsupported, build_all, registered};
use serde_json::{Map, Value};

// The registry macros expand to this crate's own path for the collector.
#[doc(hidden)]
pub use inventory;

/// A message body: always a JSON object.
pub type Json = Map<String, Value>;

/// A boxed future, so [`Capability`] stays object safe.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One request, as a capability receives it.
pub struct Ctx<'a> {
    /// The enrolment the request arrived on.
    pub scope: &'a Scope,
    /// Fires when the request should stop.
    pub cancel: Cancel,
}

/// Which work a kill covers (`105/14`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KillScope {
    /// Everything of this enrolment.
    All,
    /// One project, by UUID.
    Project(String),
    /// These runs, by UUID, and their delegates.
    Runs(Vec<String>),
}

/// Why a capability is told to stop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Shutdown {
    /// The daemon exits: finish or drop everything, zeroize.
    Exit,
    /// The kill switch.
    Kill(KillScope),
    /// These items were revoked (`secret.evict`): stop whatever holds one.
    Evict(Vec<bma_types::ItemId>),
}

/// What a stop did, as counts: the kill switch answers with them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stopped {
    /// Processes, servers, queries or watches that were running and are gone.
    pub stopped: u32,
    /// Those still alive after the stop: a kill never reports done over a survivor.
    pub survivors: u32,
}

/// What a capability reports for `hello` (the lists) and `status` (the counts). Lists name what
/// is enabled on this machine, nothing more; counts are never content.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Probe {
    /// Sandbox modes that work here (`105/12`).
    pub sandbox: Vec<String>,
    /// Vendor adapters found (`op`, `bws`).
    pub adapters: Vec<String>,
    /// Agent runtimes found (`107/15`).
    pub runtimes: Vec<String>,
    /// Stdio runners found (`node`, `uv`, `docker`).
    pub mcp_runners: Vec<String>,
    /// Database dialects served.
    pub db: Vec<String>,
    /// Runs alive now.
    pub runs_active: u32,
    /// Stdio servers alive now.
    pub mcp_active: u32,
    /// Bytes behind result handles.
    pub handles_bytes: u64,
}

impl Probe {
    /// Adds `other`'s lists and counts to this one.
    pub fn merge(&mut self, other: Probe) {
        self.sandbox.extend(other.sandbox);
        self.adapters.extend(other.adapters);
        self.runtimes.extend(other.runtimes);
        self.mcp_runners.extend(other.mcp_runners);
        self.db.extend(other.db);
        self.runs_active = self.runs_active.saturating_add(other.runs_active);
        self.mcp_active = self.mcp_active.saturating_add(other.mcp_active);
        self.handles_bytes = self.handles_bytes.saturating_add(other.handles_bytes);
    }
}

/// One capability of one enrolment.
pub trait Capability: Send + Sync + 'static {
    /// Answers one message of a type this capability registered. The answer is the body of the
    /// `<t>.result` reply; a refusal becomes its `code`, `cause` and `meta`.
    fn handle<'a>(
        &'a self,
        ctx: &'a Ctx<'a>,
        t: &'a str,
        body: Json,
    ) -> BoxFuture<'a, Result<Json, Refusal>>;

    /// Stops what `reason` covers and says what happened. The default holds nothing to stop.
    fn shutdown<'a>(&'a self, reason: &'a Shutdown) -> BoxFuture<'a, Stopped> {
        let _ = reason;
        Box::pin(async { Stopped::default() })
    }

    /// What this capability adds to `hello` and `status`.
    fn probe(&self) -> Probe {
        Probe::default()
    }
}
