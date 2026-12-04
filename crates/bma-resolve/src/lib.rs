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

pub mod bw;
pub mod cache;
mod child;
pub mod convert;
mod input;
pub mod keyring;
pub mod op;
pub mod reference;
pub mod resolver;
pub mod subprocess;

pub use bw::{BwRegion, BwSource};
pub use cache::{Cache, Clock};
pub use input::{ResolveInput, Resolved, SecretControl, SecretRef, Source};
pub use keyring::{
    HelperKeyring, Keyring, ManagedKeys, Opened, SealedItem, SidecarKeyring, VaultKind,
};
pub use op::{OpRegion, OpSource};
pub use reference::{BwField, Reference};
pub use resolver::Resolver;
pub use subprocess::{Cli, locate};
