//! The key service seam of the managed vault (plan 104 slice 25).
//!
//! The managed vault keeps two kinds of thing outside the app's database: a root key in a
//! hardware-protected cloud key service, which wraps and unwraps org keys and entry keys, and a key
//! store bucket of small objects (wrapped org keys `orgkeys/<org>`, wrapped data keys
//! `dk/<org>/<secret>/<version>/<dk id>`, active pointers `active/<org>/<secret>`, consumed entry
//! nonces `consumed/<org>/<nonce>`). [`KeyService`] is both, behind one trait:
//!
//! - [`fake::FakeKeyService`]: file-backed, for development, tests and the red-team suite. Two
//!   instances over one directory, in one process or two, agree.
//! - [`gcp::GcpKeyService`]: Google Cloud KMS (an HSM key) and Cloud Storage, reached through
//!   `bma-broker` with a workload identity federation token.
//!
//! [`smoke`] runs the same checks against either.
//!
//! The trait is synchronous on purpose: executors call it from the blocking pool
//! (`tokio::task::spawn_blocking`), never from an async worker thread.

mod error;
pub mod fake;
pub mod gcp;
mod name;
mod smoke;
mod types;

pub use error::KeyError;
pub use name::{MAX_NAME_BYTES, ObjectName};
pub use smoke::{Outcome, SmokeReport, SmokeStep, smoke};
pub use types::{
    Clock, Fetched, Generation, Listed, Object, Precondition, RootVersion, Wrapped, system_clock,
};

use zeroize::Zeroizing;

/// The key service: root key operations and the key store bucket. Every method blocks.
pub trait KeyService: Send + Sync {
    /// Wraps `plaintext` under the current root key version, binding `aad`.
    fn wrap(&self, plaintext: &[u8], aad: &[u8]) -> Result<Wrapped, KeyError>;

    /// Unwraps under any root key version still kept. A wrong `aad`, another key's bytes or a
    /// tampered byte is [`KeyError::Invalid`].
    fn unwrap(&self, wrapped: &Wrapped, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyError>;

    /// The root key version [`KeyService::wrap`] uses now.
    fn current_root(&self) -> Result<RootVersion, KeyError>;

    /// One object, or `None` when there is none.
    fn get(&self, name: &ObjectName) -> Result<Option<Object>, KeyError>;

    /// A conditional read: [`Fetched::Unchanged`] while the object is still at `known`.
    fn get_if_changed(&self, name: &ObjectName, known: Generation) -> Result<Fetched, KeyError>;

    /// Writes an object. [`KeyError::Conflict`] when `pre` does not hold, and nothing changed.
    fn put(
        &self,
        name: &ObjectName,
        bytes: &[u8],
        pre: Precondition,
    ) -> Result<Generation, KeyError>;

    /// Deletes an object. Deleting one that is not there succeeds.
    fn delete(&self, name: &ObjectName) -> Result<(), KeyError>;

    /// Every object whose name starts with `prefix` (a plain string prefix), sorted by name.
    /// Paging is done inside.
    fn list(&self, prefix: &str) -> Result<Vec<Listed>, KeyError>;

    /// A cheap check for `/readyz`: the service answers for this identity.
    fn ready(&self) -> Result<(), KeyError>;
}
