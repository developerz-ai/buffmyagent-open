//! A call a capability runs itself (a stdio `mcp.call`) is admitted through the enrolment's
//! executor (`Executor::admit_call`): once, also after a restart (the id is in `consumed.redb`),
//! and never with an `exp` past the ceiling.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::str::FromStr;

use bma_capability::Host;
use bma_daemon::admit::MAX_AHEAD;
use bma_types::{Code, ConnectionId};
use support::exec::{CONNECTION, nonce, now};
use support::{ORG_A, World};

#[test]
fn a_call_is_admitted_once_and_stays_a_replay_after_a_restart() {
    let world = World::new();
    world.seed("acme", ORG_A, Vec::new(), None);
    let connection = ConnectionId::from_str(CONNECTION).unwrap();
    let id = format!("mcp:{}", nonce());
    let exp = now() + 300;
    let ctx = world.open("acme");
    ctx.executor(connection).admit_call(&id, exp).unwrap();
    let again = ctx.executor(connection).admit_call(&id, exp).unwrap_err();
    assert_eq!(again.code, Code::BrokerRequestReplayed);
    drop(ctx);
    // A restart: a new process memory, the same ledger.
    let ctx = world.open("acme");
    let after = ctx.executor(connection).admit_call(&id, exp).unwrap_err();
    assert_eq!(after.code, Code::BrokerRequestReplayed);
    // Another call is admitted.
    let other = format!("mcp:{}", nonce());
    ctx.executor(connection).admit_call(&other, exp).unwrap();
}

#[test]
fn an_exp_past_the_ceiling_or_already_past_is_refused_and_frees_the_id() {
    let world = World::new();
    world.seed("acme", ORG_A, Vec::new(), None);
    let connection = ConnectionId::from_str(CONNECTION).unwrap();
    let ctx = world.open("acme");
    let exec = ctx.executor(connection);
    let id = format!("mcp:{}", nonce());
    let far = now() + MAX_AHEAD + 3600;
    let refused = exec.admit_call(&id, far).unwrap_err();
    assert_eq!(
        (refused.code, refused.cause.as_deref()),
        (Code::BrokerRequestInvalid, Some("exp"))
    );
    let past = exec.admit_call(&id, now() - 1).unwrap_err();
    assert_eq!(past.code, Code::BrokerRequestExpired);
    // Refused admissions took nothing: the corrected call goes through under the same id.
    exec.admit_call(&id, now() + 300).unwrap();
}
