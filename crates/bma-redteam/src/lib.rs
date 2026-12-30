//! The red-team suite (plan 104, slice 17): hostile peers the executor must survive, and the cases
//! under `tests/` that stand them up against the executor both targets run.
//!
//! A case names what an attacker controls, what the executor must refuse, and the evidence it
//! checks (bytes the peer saw, connections counted by source): never only the error code.
//! Slice 19 (pools) and slice 20 (proxies) add their cases here first: `pool_never_crosses`, and
//! the `proxy_` family over `tests/proxy_support/` and [`proxies`].
//!
//! The 105/18 cases (`helper_open_proxy`, `helper_cross_user`, `cloud_marks_local`,
//! `helper_fallback_leak`) drive the real helper instead, `buffmyagent run` against a fake cloud.
//! That binary is `bins/helper/src/main.rs` built a second time under the name
//! `buffmyagent-redteam` (see `Cargo.toml`), so `cargo test -p bma-redteam` builds and runs it
//! with no other step.
//!
//! The managed vault's suite (plan 104, slice 25) is the `managed_` family: what a compromised
//! control plane can do to the sidecars. Each of those cases plays the app as an attacker. It
//! holds the sidecars' bearer, every envelope the database ever stored and every request it ever
//! relayed, and it may call any route in any order on any replica. It never holds a key: those
//! stay in the key store. Its harness is `bma_sidecar::testing` (two replicas over one fake key
//! store, a manual clock, scripted TLS upstreams). `cargo test -p bma-redteam managed_` runs the
//! family: every case sits in a module named after its file.
//!
//! The sealed credential forms' suite (plan 104, slice 27) is the `form_` family, on the same
//! harness: a form that lowers the visibility of a secret, rules changed after the values were
//! typed, a sealed field's placeholder where no rule puts it, the display route as an oracle,
//! a bound host that echoes every sealed field, and an entry replayed. `cargo test -p bma-redteam
//! form_` runs it; [`forms`] holds what its cases share.
//!
//! The files with no prefix (`unbound_host`, `redirect_exfil`, `reflection`, `replay` and the others)
//! attack the sidecar's executor on the same harness. Where it can be done they run each attack a
//! second time against [`naive`], an executor with no checks, in a test whose name starts with
//! `an_executor_with_no_checks`, and fail unless the attacker then receives the secret: a case whose
//! server hears nothing from either proves nothing. `bin/redteam --naive` runs those.
//!
//! Helpers more than one case needs go in a module here, one topic per file.

pub mod answers;
pub mod canary;
pub mod doors;
pub mod envelope_edit;
pub mod forms;
pub mod key_store;
pub mod managed_use;
pub mod naive;
pub mod proxies;
pub mod reconcile;
pub mod target;
pub mod tunnel_source;

pub use bma_sidecar::testing;
