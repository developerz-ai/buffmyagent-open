//! [`admit`]: whose call this helper serves, decided before anything is resolved or dialed. The
//! helper serves its owner's org enrolment only: no listener, no proxy server, no relay between
//! users (`105/18` step 4).
//!
//! | Caller | Connection | Answer |
//! |---|---|---|
//! | the owner | any | admitted (private addresses still need the local mark and the sealed flag) |
//! | anyone else | switch off in `grants.json` | `X_SECRET_NOT_GRANTED`, reason `owner_pc_off` |
//! | anyone else | switch on, with a sealed binding | admitted: the binding's hosts only |
//! | anyone else | switch on, an open fetch or no secret | `X_SECRET_NOT_GRANTED`, reason `unbound` |
//! | owner unknown (see [`Owner`]) | an open fetch, or switch off | `X_SECRET_NOT_GRANTED`, reason `owner_unknown` |
//! | owner unknown | switch on | as a teammate's: a sealed binding runs, anything else is `unbound` |
//!
//! With no owner known nobody is the owner, so every call is treated as a teammate's: only what
//! the person at this machine turned on runs. A call with no person (an agent token that names
//! none) is never the owner's.
//!
//! What this rests on: `actor.person` is the app's word for who asked. It holds against a
//! mistaken control plane (one that routes a teammate's call to the wrong helper), not against
//! a compromised one, which can name the owner in any frame; against that, the local gates
//! (`bma-approval`) and the local marks are what stay.

use bma_capability::Refusal;
use bma_types::{Code, ConnectionId};

use crate::grants::Grants;
use crate::owner::Owner;

/// The facts of one call that [`admit`] reads, taken from the strictly parsed request.
#[derive(Clone, Copy, Debug)]
pub struct Call<'a> {
    /// `actor.person`.
    pub person: Option<&'a str>,
    /// `connection.id`.
    pub connection: ConnectionId,
    /// `connection.open`, or no hosts at all: an open fetch (plan 109).
    pub open: bool,
    /// The connection has a secret whose sealed binding the resolver compares with hosts the row
    /// names (an `exec` with an empty row has none), or a stdio server takes a sealed variable.
    pub has_secret: bool,
}

fn refused(reason: &'static str) -> Refusal {
    Refusal::from(Code::SecretNotGranted)
        .with_cause(reason)
        .with_meta("reason", reason)
}

/// Admits `call` on this helper, or refuses it with the reason of the module table.
///
/// # Errors
///
/// `X_SECRET_NOT_GRANTED` with `meta.reason` `owner_pc_off`, `unbound` or `owner_unknown`.
pub fn admit(owner: &Owner, grants: &Grants, call: &Call<'_>) -> Result<(), Refusal> {
    match owner {
        Owner::Known(owner) if call.person == Some(owner.as_str()) => Ok(()),
        Owner::Known(_) if !grants.is_on(call.connection) => Err(refused("owner_pc_off")),
        Owner::Known(_) if call.open || !call.has_secret => Err(refused("unbound")),
        Owner::Known(_) => Ok(()),
        Owner::Unknown if call.open || !grants.is_on(call.connection) => {
            Err(refused("owner_unknown"))
        }
        Owner::Unknown if !call.has_secret => Err(refused("unbound")),
        Owner::Unknown => Ok(()),
    }
}

/// Admits work that serves no connection and reaches no sealed binding (`mcp.resolve` fetches a
/// package from its registry on this PC): the owner's only.
///
/// # Errors
///
/// `X_SECRET_NOT_GRANTED` with `meta.reason` `unbound` for anyone else, `owner_unknown` when no
/// owner is known.
pub fn admit_owner(owner: &Owner, person: Option<&str>) -> Result<(), Refusal> {
    match owner {
        Owner::Known(owner) if person == Some(owner.as_str()) => Ok(()),
        Owner::Known(_) => Err(refused("unbound")),
        Owner::Unknown => Err(refused("owner_unknown")),
    }
}

#[cfg(test)]
#[path = "admit_tests.rs"]
mod tests;
