//! The key service seam of the managed vault (plan 104 slice 25).
//!
//! The managed vault keeps two kinds of thing outside the app's database: a root key in a
//! hardware-protected cloud key service, which wraps and unwraps org keys and entry keys, and a key
//! store bucket of small objects (wrapped org keys `orgkeys/<org>`, wrapped data keys
//! `dk/<org>/<secret>/<version>/<dk id>`, active pointers `active/<org>/<secret>`, consumed entry
//! nonces `consumed/<org>/<nonce>`). [`KeyService`] is both, behind one trait:
//!
//! - `fake::FakeKeyService`: file-backed, for development, tests and the red-team suite. Two
//!   instances over one directory, in one process or two, agree. Compiled only with the `fake`
//!   feature, which no release build turns on: its root key sits on the local disk.
//! - [`gcp::GcpKeyService`]: Google Cloud KMS (an HSM key) and Cloud Storage, reached through
//!   `bma-broker` with a workload identity federation token.
//!
//! [`smoke`] runs the same checks against either.
//!
//! The trait is synchronous on purpose: executors call it from the blocking pool
//! (`tokio::task::spawn_blocking`), never from an async worker thread.

mod error;
#[cfg(feature = "fake")]
pub mod fake;
pub mod gcp;
mod name;
mod smoke;
mod types;

pub use error::KeyError;
pub use name::{MAX_NAME_BYTES, ObjectName};
pub use smoke::{Outcome, SmokeReport, SmokeStep, smoke};
pub use types::{
    Clock, DeleteIf, Fetched, Generation, ListPage, Listed, Object, Precondition, RootVersion,
    Wrapped, system_clock,
};

/// The most objects one [`KeyService::list_page`] call answers (Cloud Storage's own maximum).
pub const MAX_PAGE: usize = 1000;
/// The object [`KeyService::ready`] reads from the bucket: the lease the vault's sweep rewrites
/// every minute. Missing counts as ready; a refusal or no answer does not.
pub const READY_OBJECT: &str = "locks/sweep";
/// The most objects [`KeyService::list`] collects. A prefix that may hold more is read page by
/// page with [`KeyService::list_page`].
pub const MAX_LIST: usize = 10_000;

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

    /// Deletes an object. Deleting one that is not there succeeds, whatever `pre` says.
    /// [`KeyError::Conflict`] when `pre` names a generation and the object is at another one:
    /// nothing was deleted.
    fn delete(&self, name: &ObjectName, pre: DeleteIf) -> Result<(), KeyError>;

    /// One page of the objects whose name starts with `prefix` (a plain string prefix), sorted
    /// by name: at most `max` (1 to [`MAX_PAGE`], else [`KeyError::Invalid`]), from `token` (the
    /// `next` of the page before, `None` for the first). A name that is not a valid
    /// [`ObjectName`] is skipped and counted, never an error.
    fn list_page(
        &self,
        prefix: &str,
        token: Option<&str>,
        max: usize,
    ) -> Result<ListPage, KeyError>;

    /// Every object under `prefix`, sorted by name: [`KeyService::list_page`] to the end. For
    /// small prefixes only: past [`MAX_LIST`] objects it answers [`KeyError::Unavailable`].
    /// Skipped names are not reported here.
    fn list(&self, prefix: &str) -> Result<Vec<Listed>, KeyError> {
        let mut found = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let page = self.list_page(prefix, token.as_deref(), MAX_PAGE)?;
            found.extend(page.items);
            if found.len() > MAX_LIST {
                return Err(KeyError::Unavailable);
            }
            match page.next {
                Some(next) => token = Some(next),
                None => return Ok(found),
            }
        }
    }

    /// A cheap check for `/readyz`: the root key and the bucket both answer for this identity
    /// (one wrap of a fixed probe, one read of [`READY_OBJECT`]).
    fn ready(&self) -> Result<(), KeyError>;
}
