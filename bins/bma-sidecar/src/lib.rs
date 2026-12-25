//! The cloud sidecar (plan 104, slice 12): the executor of `bma-exec` behind the HTTP contract
//! `proto/sidecar.v1.openapi.json`.
//!
//! | Module | Holds |
//! |---|---|
//! | [`config`] | The environment, parsed once: role, ports, tokens, deny ranges, probe targets |
//! | [`tls`] | The contract's certificate, its clients' authority, their renewal, where it listens |
//! | [`tokens`] | The app's bearer tokens, compared in constant time |
//! | [`http`], [`state`] | The router, the auth and drain layer, the body limit, the error body; what handlers share |
//! | [`routes`], [`outcome`] | One handler per contract route |
//! | [`steps`] | `exec.batch`, `cancel`, `drain`, and the pool metrics (slice 19) |
//! | [`limits`] | Calls in flight and the bytes their bodies hold, past either 503 busy |
//! | [`metrics`] | Counts and durations by route, kind and code, as Prometheus text |
//! | [`key_config`] | The managed vault's settings: the key service and the entry keys |
//! | [`keys`] | The managed keyring seam, the system clock |
//! | [`vault`] | The managed vault's routes and its sweep (slice 25) |
//! | [`gate`] | Signed gates the app cannot lower: the helper's matcher, fed from the envelope |
//! | [`gate_rules`] | What each sealed gate class asks a proof for |
//! | [`approvals`] | The approval store every replica shares |
//! | [`custody`], [`lease`] | Upstream OAuth token sets and the refresh lease, on the managed vault |
//! | [`serve`] | Listening, SIGTERM, the 25 s drain |
//! | [`harden`] | Core dumps off, not dumpable, memory locked, no root, no database variables |
//! | [`probe`] | The `probe-egress` subcommand |
//! | [`wiring`] | The parts a production replica runs on, with or without a key service; `op` |
//! | `testing` | Feature `testing`: two replicas over one fake key store, for tests and the red-team suite |
//!
//! `main.rs` is the only file that reads the process environment.

pub mod approvals;
pub mod config;
pub mod custody;
pub mod gate;
pub mod gate_rules;
pub mod harden;
pub mod http;
pub mod key_config;
pub mod keys;
pub mod lease;
pub mod limits;
pub mod metrics;
pub mod outcome;
pub mod probe;
pub mod routes;
pub mod serve;
pub mod state;
pub mod steps;
#[cfg(feature = "testing")]
pub mod testing;
pub mod tls;
pub mod tokens;
pub mod vault;
pub mod wiring;

pub use config::{Config, ConfigError, ProbeConfig};
pub use http::{AppState, ROUTES, metrics_router, router};
pub use key_config::{KeyServiceConfig, VaultConfig};
pub use keys::{ManagedKeyring, NoKeyService, SystemClock};
pub use limits::Limits;
pub use tls::{Tls, TlsError, TlsFiles};
pub use tokens::AppTokens;
