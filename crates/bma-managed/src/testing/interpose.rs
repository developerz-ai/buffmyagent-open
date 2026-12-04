//! A key service that runs a step of the test right before one write of the vault: how a race
//! between two replicas is played out in a fixed order, without sleeping.

use std::sync::{Arc, Mutex};

use bma_keysvc::{
    Fetched, Generation, KeyError, KeyService, Listed, Object, ObjectName, Precondition,
    RootVersion, Wrapped,
};
use zeroize::Zeroizing;

type Step = Box<dyn FnOnce() + Send>;

/// Wraps a key service. See [`Interposed::before_put`].
pub struct Interposed {
    inner: Arc<dyn KeyService>,
    waiting: Mutex<Option<(String, Step)>>,
}

impl Interposed {
    /// A pass-through over `inner`.
    #[must_use]
    pub fn over(inner: Arc<dyn KeyService>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            waiting: Mutex::new(None),
        })
    }

    /// Runs `step` once, right before the next `put` to an object whose name starts with
    /// `prefix`. The step may write to the store, block on a channel, or set the next step.
    pub fn before_put(&self, prefix: &str, step: impl FnOnce() + Send + 'static) {
        *self.waiting.lock().unwrap() = Some((prefix.to_owned(), Box::new(step)));
    }

    fn due(&self, name: &ObjectName) -> Option<Step> {
        let mut waiting = self.waiting.lock().unwrap();
        let matches = waiting
            .as_ref()
            .is_some_and(|(prefix, _)| name.as_str().starts_with(prefix.as_str()));
        if matches {
            waiting.take().map(|(_, step)| step)
        } else {
            None
        }
    }
}

impl KeyService for Interposed {
    fn wrap(&self, plaintext: &[u8], aad: &[u8]) -> Result<Wrapped, KeyError> {
        self.inner.wrap(plaintext, aad)
    }

    fn unwrap(&self, wrapped: &Wrapped, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        self.inner.unwrap(wrapped, aad)
    }

    fn current_root(&self) -> Result<RootVersion, KeyError> {
        self.inner.current_root()
    }

    fn get(&self, name: &ObjectName) -> Result<Option<Object>, KeyError> {
        self.inner.get(name)
    }

    fn get_if_changed(&self, name: &ObjectName, known: Generation) -> Result<Fetched, KeyError> {
        self.inner.get_if_changed(name, known)
    }

    fn put(
        &self,
        name: &ObjectName,
        bytes: &[u8],
        pre: Precondition,
    ) -> Result<Generation, KeyError> {
        // The lock is released before the step runs: the step may set the next one.
        if let Some(step) = self.due(name) {
            step();
        }
        self.inner.put(name, bytes, pre)
    }

    fn delete(&self, name: &ObjectName) -> Result<(), KeyError> {
        self.inner.delete(name)
    }

    fn list(&self, prefix: &str) -> Result<Vec<Listed>, KeyError> {
        self.inner.list(prefix)
    }

    fn ready(&self) -> Result<(), KeyError> {
        self.inner.ready()
    }
}
