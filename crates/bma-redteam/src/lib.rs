//! The red-team suite (plan 104, slice 17): hostile peers the executor must survive, and the cases
//! under `tests/` that stand them up against the executor both targets run.
//!
//! A case names what an attacker controls, what the executor must refuse, and the evidence it
//! checks (bytes the peer saw, connections counted by source): never only the error code.
//!
//! The 105/18 cases (`helper_open_proxy`, `helper_cross_user`, `cloud_marks_local`,
//! `helper_fallback_leak`) drive the real helper instead, `buffmyagent run` against a fake cloud.
//! That binary is `bins/helper/src/main.rs` built a second time under the name
//! `buffmyagent-redteam` (see `Cargo.toml`), so `cargo test -p bma-redteam` builds and runs it
//! with no other step.

pub mod proxies;
pub mod target;
pub mod tunnel_source;
