//! Local database access through the helper (`105/07`): finding and reaching a database on the
//! person's machine or network. The SQL engine, its guard layers and classes are `bma-exec`'s
//! (`104/10`); this crate adds what is local.
//!
//! | Module | Holds |
//! |---|---|
//! | [`target`] | which targets a helper may reach (loopback, Unix socket, private, public) and their TLS |
//! | [`socket`] | a Unix socket opened only after its path, owner and inode checks |
//! | [`discover`] | `db discover`: what listens on this machine, printed, never sent |
//! | [`roles`] | `db role`: the least-privilege statements with new passwords, shown once |
//! | [`scram`] | the SCRAM-SHA-256 verifier `db role` prints in place of a Postgres password |
//! | [`probe`] | the `db.probe` capability: "test connection" through `bma_exec::sql::probe` |
//!
//! One connection per call, as `bma-exec` does today: pools are `104/19`'s.

pub mod discover;
pub mod probe;
pub mod roles;
pub mod scram;
pub mod socket;
pub mod target;

bma_capability::register!("bma-dbbridge", ["db.probe"], probe::build);
