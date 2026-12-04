//! The cloud sidecar (plan 104, slice 12): the executor of `bma-exec` behind the HTTP contract
//! `proto/sidecar.v1.openapi.json`.
//!
//! | Module | Holds |
//! |---|---|
//! | [`config`] | The environment, parsed once: role, ports, tokens, deny ranges, probe targets |
//! | [`tokens`] | The app's bearer tokens, compared in constant time |
//! | [`http`] | The router, the auth and drain layer, the body limit, the error body |
//! | [`routes`], [`outcome`] | One handler per contract route |
//! | [`steps`] | `exec.batch`, `cancel`, `drain`, and the pool metrics (slice 19) |
//! | [`limits`] | Calls in flight and the bytes their bodies hold, past either 503 busy |
//! | [`metrics`] | Counts and durations by route, kind and code, as Prometheus text |
//! | [`keys`] | The managed keyring seam (no key service yet), the system clock |
//! | [`serve`] | Listening, SIGTERM, the 25 s drain |
//! | [`harden`] | Core dumps off, not dumpable, memory locked, no root, no database variables |
//! | [`probe`] | The `probe-egress` subcommand |
//! | [`wiring`] | The parts a production replica runs on: no shared approval store yet, `op` |
//!
//! `main.rs` is the only file that reads the process environment.

pub mod config;
pub mod harden;
pub mod http;
pub mod keys;
pub mod limits;
pub mod metrics;
pub mod outcome;
pub mod probe;
pub mod routes;
pub mod serve;
pub mod steps;
pub mod tokens;
pub mod wiring;

pub use config::{Config, ConfigError, ProbeConfig};
pub use http::{AppState, ROUTES, metrics_router, router};
pub use keys::{ManagedKeyring, NoKeyService, SystemClock};
pub use limits::Limits;
pub use tokens::AppTokens;
