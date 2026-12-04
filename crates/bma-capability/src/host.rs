//! [`Scope`]: the enrolment a capability instance serves, and [`Host`]: what the daemon lends it.

use std::path::PathBuf;
use std::sync::{Arc, Weak};

use bma_exec::Executor;
use bma_types::{Code, ConnectionId, OrgId};

use crate::{BoxFuture, Shutdown, Stopped};

/// Where one enrolment keeps its files. None of them ever holds a secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dirs {
    /// `enrolments/<org-slug>/` under the config directory: `enrolment.json`, `pins.json`,
    /// `gates.json`, `consumed.redb`, `local.json`, `workspaces.json`. Mode 0700.
    pub enrolment: PathBuf,
    /// `<org-slug>/` under the state directory: handles, logs, run records, caches. Mode 0700.
    pub state: PathBuf,
}

/// The one enrolment a capability instance serves. Built once per org by the daemon; a
/// capability never sees another org's scope.
#[derive(Clone)]
pub struct Scope {
    /// The org.
    pub org: OrgId,
    /// Its slug, the directory name.
    pub org_slug: String,
    /// This helper's row in that org.
    pub helper_id: String,
    /// This enrolment's directories.
    pub dirs: Dirs,
    /// The daemon's side. Weak: the daemon owns the capabilities, not the reverse.
    pub host: Weak<dyn Host>,
}

impl Scope {
    /// The daemon's side, while the enrolment is alive.
    ///
    /// # Errors
    ///
    /// `X_HELPER_OFFLINE` once the enrolment was torn down.
    pub fn host(&self) -> Result<Arc<dyn Host>, Code> {
        self.host.upgrade().ok_or(Code::HelperOffline)
    }
}

/// What the daemon lends the capabilities of one enrolment.
pub trait Host: Send + Sync {
    /// The executor that runs calls of `connection`: its broker may dial a private address only
    /// when the person marked that connection local at this machine (`105/18`).
    fn executor(&self, connection: ConnectionId) -> Arc<Executor>;

    /// Tells every capability of this enrolment, and the daemon's own in-flight calls, to stop
    /// what `reason` covers. One row per capability, by its registered name.
    fn stop<'a>(&'a self, reason: &'a Shutdown) -> BoxFuture<'a, Vec<(&'static str, Stopped)>>;

    /// The pause this enrolment is under, by id (`105/14`).
    fn paused(&self) -> Option<String>;

    /// Sets or clears the pause.
    ///
    /// # Errors
    ///
    /// The flag could not be stored: the enrolment stays as it was.
    fn set_paused(&self, pause: Option<String>) -> Result<(), Code>;

    /// Sets or clears the pause in memory now and stores it without blocking the caller's
    /// thread: the future resolves once it is stored. The kill switch uses it, so a slow disk
    /// never holds back its stop or its answer (`105/14`). The default is [`Host::set_paused`].
    fn pause_now<'a>(&'a self, pause: Option<String>) -> BoxFuture<'a, Result<(), Code>> {
        let stored = self.set_paused(pause);
        Box::pin(async move { stored })
    }
}
