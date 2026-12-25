//! [`Cancel`]: whose work stops, by person, agent or grant, and for a person by membership.

use bma_broker::Refusal;
use bma_types::{Code, OrgId};
use schemars::JsonSchema;
use serde::Deserialize;

use super::WorkFacts;
use crate::check::is_uuid;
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
    /// With a `user:` actor only: the membership that ended. A call that carries another one in
    /// `actor.membership` goes on; a call that carries none is stopped.
    #[serde(default)]
    #[schemars(with = "Option<Uuid>")]
    pub membership: Option<String>,
}

impl Cancel {
    /// The shape: exactly one of `actor` and `grant`, and a membership only of a person.
    ///
    /// # Errors
    ///
    /// `X_BROKER_REQUEST_INVALID`.
    pub fn check(&self) -> Result<(), Refusal> {
        let id_of = |kind: &str| self.actor.as_deref().and_then(|who| who.strip_prefix(kind));
        let person = id_of("user:").is_some_and(is_uuid);
        let named = match (&self.actor, &self.grant) {
            (Some(_), None) => person || id_of("agent:").is_some_and(is_uuid),
            (None, Some(grant)) => is_uuid(grant),
            _ => false,
        };
        let membership_ok = self
            .membership
            .as_deref()
            .is_none_or(|membership| person && is_uuid(membership));
        if named && membership_ok {
            Ok(())
        } else {
            Err(Refusal::from(Code::BrokerRequestInvalid).with_cause("cancel"))
        }
    }

    /// Whether the call `facts` tells of is one this stops.
    pub(super) fn covers(&self, facts: &WorkFacts) -> bool {
        facts.org == self.org
            && match (&self.actor, &self.grant) {
                (Some(actor), _) => is_by(actor, facts) && !self.is_of_another(facts),
                (None, Some(grant)) => facts.grant.as_ref() == Some(grant),
                (None, None) => false,
            }
    }

    /// Whether the call was made on another membership than the one that ended.
    fn is_of_another(&self, facts: &WorkFacts) -> bool {
        match (&self.membership, &facts.membership) {
            (Some(ended), Some(of_call)) => ended != of_call,
            _ => false,
        }
    }
}

/// Whether `actor` is who asked: the canonical actor, or the person behind an agent.
fn is_by(actor: &str, facts: &WorkFacts) -> bool {
    let person = facts.person.as_ref();
    facts.actor == actor || person.is_some_and(|person| actor == format!("user:{person}"))
}
