//! Work in flight, queued or running: what `cancel { actor | grant }` stops, and what a drain's
//! hard stop ends. Every call registers before it waits for a lane, so a queued call is
//! cancelled as surely as a running one.
//!
//! Removing a grant or a member does not drain a secret's pools (the owner's own calls share
//! them): the app sends `cancel`, and only the work started for that actor or grant stops. A kill
//! switch scoped to a project or to runs stops that work at once ([`Works::kill`]).

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use bma_broker::Refusal;
use bma_broker::pool::DrainScope;
use bma_types::{Code, ConnectionId, ItemId, OrgId};
use schemars::JsonSchema;
use serde::Deserialize;
use tokio::sync::{Notify, futures::Notified};
use tokio::time::{Instant, Timeout};

use crate::check;
use crate::message::ExecRequest;
use crate::schema::Uuid;

/// `POST /v1/cancel` (and the helper's tunnel twin): stop the work of one actor or one grant in
/// one org. Exactly one of `actor` and `grant`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Cancel {
    /// The org.
    #[schemars(with = "Uuid")]
    pub org: OrgId,
    /// `user:<uuid>` (also stops the agents that person's calls ran as) or `agent:<uuid>`.
    #[serde(default)]
    pub actor: Option<String>,
    /// A grant's UUID: the calls that carried it in `actor.grant`.
    #[serde(default)]
    #[schemars(with = "Option<Uuid>")]
    pub grant: Option<String>,
}

impl Cancel {
    /// The shape: exactly one of `actor` and `grant`.
    ///
    /// # Errors
    ///
    /// `X_BROKER_REQUEST_INVALID`.
    pub fn check(&self) -> Result<(), Refusal> {
        let actor_ok = self.actor.as_deref().is_none_or(|actor| {
            ["user:", "agent:"]
                .iter()
                .any(|kind| actor.strip_prefix(kind).is_some_and(crate::check::is_uuid))
        });
        let grant_ok = self.grant.as_deref().is_none_or(crate::check::is_uuid);
        if self.actor.is_some() != self.grant.is_some() && actor_ok && grant_ok {
            Ok(())
        } else {
            Err(Refusal::from(Code::BrokerRequestInvalid).with_cause("cancel"))
        }
    }
}

/// Who and what one call is for.
#[derive(Clone, Debug)]
pub struct WorkFacts {
    /// The org.
    pub org: OrgId,
    /// The connection.
    pub connection: ConnectionId,
    /// The sealed items it may open.
    pub items: Vec<ItemId>,
    /// The canonical actor: `agent:<uuid>` or `user:<uuid>`.
    pub actor: String,
    /// The person behind it, if any.
    pub person: Option<String>,
    /// The grant it runs under, if any.
    pub grant: Option<String>,
    /// The project's UUID.
    pub project: String,
    /// The run's UUID, if any.
    pub run: Option<String>,
}

/// What a scoped kill switch names (`105/14`): one project, or some runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KillScope {
    /// One project, by UUID.
    Project(String),
    /// These runs, by UUID.
    Runs(Vec<String>),
}

impl KillScope {
    fn covers(&self, facts: &WorkFacts) -> bool {
        match self {
            Self::Project(project) => facts.project == *project,
            Self::Runs(runs) => facts.run.as_ref().is_some_and(|run| runs.contains(run)),
        }
    }
}

/// Set once; every waiter wakes with the code the call answers.
#[derive(Default)]
pub struct Stop {
    code: Mutex<Option<Code>>,
    notify: Notify,
}

impl Stop {
    fn stop(&self, code: Code) {
        let mut slot = self.code.lock().unwrap_or_else(PoisonError::into_inner);
        slot.get_or_insert(code);
        drop(slot);
        self.notify.notify_waiters();
    }

    /// The code, when the work is already stopped.
    #[must_use]
    pub fn fired(&self) -> Option<Code> {
        *self.code.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Resolves with the code once the work is stopped.
    pub async fn stopped(&self) -> Code {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(code) = *self.code.lock().unwrap_or_else(PoisonError::into_inner) {
                return code;
            }
            notified.await;
        }
    }
}

type Registry = Mutex<HashMap<u64, (WorkFacts, Arc<Stop>)>>;

fn in_scope(scope: &DrainScope, facts: &WorkFacts) -> bool {
    scope.matches_parts(facts.org, facts.connection, facts.items.iter().copied())
}

/// Every call of this executor in flight.
#[derive(Default)]
pub struct Works {
    next: AtomicU64,
    entries: Arc<Registry>,
    left: Arc<Notify>,
}

/// One registered call; dropping it unregisters.
pub struct Entered {
    entries: Arc<Registry>,
    left: Arc<Notify>,
    id: u64,
    /// Fires when the call is cancelled or hard-stopped.
    pub stop: Arc<Stop>,
}

impl Drop for Entered {
    fn drop(&mut self) {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.id);
        self.left.notify_waiters();
    }
}

impl Works {
    /// Registers a call.
    pub fn enter(&self, facts: WorkFacts) -> Entered {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let stop = Arc::new(Stop::default());
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, (facts, stop.clone()));
        Entered {
            entries: self.entries.clone(),
            left: self.left.clone(),
            id,
            stop,
        }
    }

    /// Stops the calls `cancel` names: `X_SECRET_NOT_GRANTED`, cause `cancelled`. Answers how
    /// many.
    pub fn cancel(&self, cancel: &Cancel) -> usize {
        self.stop_where(Code::SecretNotGranted, |_, facts| {
            facts.org == cancel.org
                && match (&cancel.actor, &cancel.grant) {
                    (Some(actor), _) => {
                        facts.actor == *actor
                            || facts
                                .person
                                .as_ref()
                                .is_some_and(|person| *actor == format!("user:{person}"))
                    }
                    (None, Some(grant)) => facts.grant.as_ref() == Some(grant),
                    (None, None) => false,
                }
        })
    }

    /// Calls registered from here on came after a drain that starts now.
    #[must_use]
    pub fn mark(&self) -> u64 {
        self.next.load(Ordering::Relaxed)
    }

    /// The hard stop of a drain: the calls inside `scope` registered before `mark` and still
    /// running answer `X_BROKER_DRAINING`. A call that came after the drain runs on.
    pub fn stop(&self, scope: &DrainScope, mark: u64) -> usize {
        self.stop_where(Code::BrokerDraining, |id, facts| {
            id < mark && in_scope(scope, facts)
        })
    }

    /// The kill switch for `scope` in `org`: its calls answer `X_HELPER_PAUSED` (cause `killed`)
    /// now, with no hard stop. Answers the connections they used, for the caller to drain.
    pub fn kill(&self, org: OrgId, scope: &KillScope) -> Vec<ConnectionId> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let mut connections = Vec::new();
        for (facts, stop) in entries.values() {
            if facts.org == org && scope.covers(facts) {
                stop.stop(Code::HelperPaused);
                if !connections.contains(&facts.connection) {
                    connections.push(facts.connection);
                }
            }
        }
        connections
    }

    /// The calls inside `scope` still registered.
    pub fn running(&self, scope: &DrainScope) -> usize {
        self.running_before(scope, u64::MAX)
    }

    /// The calls inside `scope` registered before `mark` and still registered.
    pub fn running_before(&self, scope: &DrainScope, mark: u64) -> usize {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries
            .iter()
            .filter(|(id, (facts, _))| **id < mark && in_scope(scope, facts))
            .count()
    }

    /// Waits until a call leaves, or `until` passes, counting from this call (see `Pool::changed`).
    pub fn changed(&self, until: Instant) -> Timeout<Notified<'_>> {
        tokio::time::timeout_at(until, self.left.notified())
    }

    fn stop_where(&self, code: Code, hit: impl Fn(u64, &WorkFacts) -> bool) -> usize {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let mut count = 0;
        for (id, (facts, stop)) in entries.iter() {
            if hit(*id, facts) {
                stop.stop(code);
                count += 1;
            }
        }
        count
    }
}

/// Who and what a call is for, for `cancel` and a drain's hard stop.
pub(crate) fn facts(request: &ExecRequest) -> WorkFacts {
    let mut items: Vec<bma_types::ItemId> = request.items.iter().map(|item| item.item_id).collect();
    if let Some(secret) = &request.connection.secret {
        items.push(secret.item);
        items.extend(secret.fallback.iter().map(|fallback| fallback.item));
    }
    let actor = &request.actor;
    WorkFacts {
        org: request.org,
        connection: request.connection.id,
        items,
        // Admitted: the context builds.
        actor: check::context(request, BTreeMap::new())
            .map(|context| context.actor)
            .unwrap_or_default(),
        person: actor.person.clone(),
        grant: actor.grant.clone(),
        project: request.project.id.clone(),
        run: actor.run.clone(),
    }
}

/// What a stopped call answers: `drained` for a drain's hard stop, `killed` for the kill switch,
/// else `cancelled`.
pub(crate) fn stop_refusal(code: Code) -> Refusal {
    let cause = match code {
        Code::BrokerDraining => "drained",
        Code::HelperPaused => "killed",
        _ => "cancelled",
    };
    Refusal::from(code).with_cause(cause)
}
