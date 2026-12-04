//! Who a handle belongs to: [`HandleOwner`], the org, project and run or client session of the
//! call that made it.

use bma_types::OrgId;

/// Who may read a handle: the org, project and run or client session of the call that made it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HandleOwner {
    /// The org.
    pub org: OrgId,
    /// The project's UUID.
    pub project: String,
    /// The run, or else the client session, of the call that made it; `None` for neither.
    pub session: Option<HandleSession>,
}

/// The run or client session a handle belongs to.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum HandleSession {
    /// A run's UUID: a kill of the run drops the handle.
    Run(String),
    /// An OAuth client id, when the call is in no run.
    Client(String),
}

impl HandleSession {
    /// The actor's run, else its client, else none.
    #[must_use]
    pub fn of(actor: &crate::message::Actor) -> Option<Self> {
        match (&actor.run, &actor.client) {
            (Some(run), _) => Some(Self::Run(run.clone())),
            (None, Some(client)) => Some(Self::Client(client.clone())),
            (None, None) => None,
        }
    }
}

impl HandleOwner {
    /// The same org and project, whatever the session: the sidecar's match.
    pub(crate) fn same_tenant(&self, other: &Self) -> bool {
        self.org == other.org && self.project == other.project
    }
}
