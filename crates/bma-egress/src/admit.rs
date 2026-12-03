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
//! | owner unknown (see [`Owner`]) | an open fetch | `X_SECRET_NOT_GRANTED`, reason `owner_unknown` |
//! | owner unknown | any other | admitted, as before this slice |
//!
//! A call with no person (an agent token that names none) is never the owner's.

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
    /// The connection has a secret, so a sealed binding names its hosts.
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
        Owner::Unknown if call.open => Err(refused("owner_unknown")),
        Owner::Unknown => Ok(()),
    }
}

#[cfg(test)]
#[path = "admit_tests.rs"]
mod tests;
