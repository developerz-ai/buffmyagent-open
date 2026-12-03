//! The project file provider seam (contract "Files"; step 10 of the slice).
//!
//! When a project has a default file provider, a result over 8 MiB is written there instead of
//! the local store, and the handle is of kind `file`: bucket, key and size. The provider asks the
//! app for a signed `PUT` or a ranged signed `GET` of one object (`104/28`) and keeps the signed
//! URL to itself: nothing in this crate ever sees, logs or answers one. Every object the store
//! created is recorded so it can be removed when the person asks (`109`).
//!
//! `104/28` is not built yet: the daemon registers no provider, and the tests run against an
//! in-memory one.

use bma_types::Code;

/// One object at a file provider. Holds no URL and no credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectRef {
    /// The bucket.
    pub bucket: String,
    /// The object key: `<org>/<project>/handles/<id>`.
    pub key: String,
    /// Its size in bytes.
    pub size: u64,
}

/// A project's file provider.
pub trait FileProvider: Send + Sync {
    /// Writes `body` as the object `key`, through one signed `PUT`, and says where it landed.
    ///
    /// # Errors
    ///
    /// The provider's refusal: nothing is stored and the store answers with it.
    fn put(&self, key: &str, body: &[u8]) -> Result<ObjectRef, Code>;

    /// `len` bytes of `object` from `offset`, through one ranged signed `GET`. Past the end: fewer.
    ///
    /// # Errors
    ///
    /// The provider's refusal, which is the answer; the handle stays for a retry. An object
    /// shorter than asked is not the one stored and the handle is forgotten.
    fn get(&self, object: &ObjectRef, offset: u64, len: u64) -> Result<Vec<u8>, Code>;
}

/// The key of handle `id`'s object: under the project's prefix.
#[must_use]
pub fn object_key(owner: &bma_exec::HandleOwner, id: &str) -> String {
    format!("{}/{}/handles/{id}", owner.org, owner.project)
}
