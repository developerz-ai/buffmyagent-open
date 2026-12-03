//! The red-team suite (plan 104, slice 17): hostile peers the executor must survive, and the cases
//! under `tests/` that stand them up against the executor both targets run.
//!
//! A case names what an attacker controls, what the executor must refuse, and the evidence it
//! checks (bytes the peer saw, connections counted by source): never only the error code.

pub mod proxies;
pub mod target;
