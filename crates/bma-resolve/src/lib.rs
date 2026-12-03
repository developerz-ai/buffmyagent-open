//! Reference resolution: turns a secret reference into its value plus its sealed binding, at
//! call time, on the executor (the helper or the cloud sidecar).
//!
//! | Module | Holds |
//! |---|---|
//! | [`reference`] | The `bma://`, `op://` and `bw://` grammar |
//! | [`keyring`] | How an executor gets an item key: helper (private vault) or sidecar (managed) |
//! | [`resolver`] | The flow, the refusals and the fallback order |
//! | [`cache`] | External values, 60 seconds, 256 entries, zeroized on eviction |
//!
//! Nothing here logs, and no `Debug` prints a value or a reference path.

pub mod cache;
pub mod keyring;
pub mod reference;
pub mod resolver;

pub use cache::{Cache, Clock};
pub use keyring::{HelperKeyring, Keyring, ManagedKeys, SealedItem, SidecarKeyring, VaultKind};
pub use reference::{BwField, Reference};
pub use resolver::{ResolveInput, Resolved, Resolver, SecretControl, SecretRef, Source};
