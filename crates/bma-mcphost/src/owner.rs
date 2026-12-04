//! Whose call it is, before a server is started (`105/18`): the same admission as `exec`
//! (`bma_egress::hook`), on the body's actor and connection. `mcp.list` and `mcp.call` are the
//! owner's, or a teammate's on a connection the owner turned on at this PC whose server takes a
//! sealed variable; a server with none is never a teammate's (`unbound`), since nothing binds
//! what it reaches. `mcp.resolve` fetches a package on this PC for no connection: the owner's
//! only.

use bma_broker::Refusal;
use bma_capability::Scope;
use bma_exec::message::Actor;
use bma_types::ConnectionId;

use crate::env::EnvEntry;

/// Admits `mcp.list` or `mcp.call` of `actor` on `connection`, whose server takes `env`.
///
/// # Errors
///
/// `X_SECRET_NOT_GRANTED` with `meta.reason` (`bma_egress::admit`).
pub(crate) fn admit(
    scope: &Scope,
    actor: &Actor,
    connection: ConnectionId,
    env: &[EnvEntry],
) -> Result<(), Refusal> {
    let call = bma_egress::Call {
        person: actor.person.as_deref(),
        connection,
        open: false,
        has_secret: env.iter().any(|entry| entry.reference.is_some()),
    };
    bma_egress::hook::admit_in(&scope.dirs.enrolment, &call)
}

/// Admits `mcp.resolve` of `actor`: the owner only.
///
/// # Errors
///
/// `X_SECRET_NOT_GRANTED` with `meta.reason` (`bma_egress::admit_owner`).
pub(crate) fn admit_resolve(scope: &Scope, actor: &Actor) -> Result<(), Refusal> {
    bma_egress::hook::admit_owner(&scope.dirs.enrolment, actor.person.as_deref())
}
