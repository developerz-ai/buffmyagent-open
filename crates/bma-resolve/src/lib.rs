//! Reference resolution: turns a secret reference into its value plus its sealed binding, at
//! call time, on the executor (the helper or the cloud sidecar).
//!
//! | Module | Holds |
//! |---|---|
//! | [`reference`] | The `bma://`, `op://` and `bw://` grammar |
//! | [`keyring`] | How an executor opens an item: helper (private vault) or sidecar (managed) |
//! | [`resolver`] | The flow, the refusals and the fallback order |
//! | [`cache`] | External values, 60 seconds, 256 entries, zeroized on eviction |
//! | [`convert`] | The sealed binding and injection as `bma_broker`'s `Binding` and `Injection` |
//! | [`subprocess`] | The hardened runner the vendor CLIs run under |
//! | `child` | Its child: pipes within caps, the deadline, the process group killed past it |
//! | [`op`] | 1Password, through `op` 2.x |
//! | [`bw`] | Bitwarden Secrets Manager, through `bws` 1.x |
//!
//! Nothing here logs, and no `Debug` prints a value or a reference path.

pub mod cache;
pub mod convert;
mod input;
pub mod keyring;
pub mod reference;
pub mod resolver;

// The vendor CLIs are child processes: native only. The browser build (104/23) resolves values
// of the private vault and refuses `op://` and `bw://` before it gets here.
#[cfg(not(target_arch = "wasm32"))]
pub mod bw;
#[cfg(not(target_arch = "wasm32"))]
mod child;
#[cfg(not(target_arch = "wasm32"))]
pub mod op;
#[cfg(not(target_arch = "wasm32"))]
pub mod subprocess;

#[cfg(not(target_arch = "wasm32"))]
pub use bw::{BwRegion, BwSource};
pub use cache::{Cache, Clock};
pub use input::{ResolveInput, Resolved, ResolvedForm, SecretControl, SecretRef, SignIn, Source};
pub use keyring::{
    HelperKeyring, Keyring, ManagedKeys, Opened, SealedItem, SidecarKeyring, VaultKind,
};
#[cfg(not(target_arch = "wasm32"))]
pub use op::{OpRegion, OpSource};
pub use reference::{BwField, Reference};
pub use resolver::Resolver;
#[cfg(not(target_arch = "wasm32"))]
pub use subprocess::{Cli, locate};
