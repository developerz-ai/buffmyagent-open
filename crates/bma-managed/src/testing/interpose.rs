//! A key service that runs a step of the test right before one call of the vault: how a race
//! between two replicas is played out in a fixed order, without sleeping. It can also answer one
//! write with an error after the write landed, as a timeout after the commit does.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bma_keysvc::{
    DeleteIf, Fetched, Generation, KeyError, KeyService, ListPage, Object, ObjectName,
    Precondition, RootVersion, Wrapped,
};
use zeroize::Zeroizing;

type Step = Box<dyn FnOnce() + Send>;

/// The call a step waits for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Call {
    Get,
    Put,
    Delete,
    Unwrap,
}

/// Wraps a key service. See [`Interposed::before_put`] and [`Interposed::before_delete`].
pub struct Interposed {
    inner: Arc<dyn KeyService>,
    waiting: Mutex<Option<(Call, String, Step)>>,
    after_get: Mutex<Option<(String, Step)>>,
    lost_answer: Mutex<Option<String>>,
    lists: AtomicUsize,
}

impl Interposed {
    /// A pass-through over `inner`.
    #[must_use]
    pub fn over(inner: Arc<dyn KeyService>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            waiting: Mutex::new(None),
            after_get: Mutex::new(None),
            lost_answer: Mutex::new(None),
            lists: AtomicUsize::new(0),
        })
    }

    /// How many listing pages were asked for so far.
    #[must_use]
    pub fn lists(&self) -> usize {
        self.lists.load(Ordering::SeqCst)
    }

    /// Runs `step` once, right before the next `put` to an object whose name starts with
    /// `prefix`. The step may write to the store, block on a channel, or set the next step.
    pub fn before_put(&self, prefix: &str, step: impl FnOnce() + Send + 'static) {
        *self.waiting.lock().unwrap() = Some((Call::Put, prefix.to_owned(), Box::new(step)));
    }

    /// Runs `step` once, right before the next `delete` of an object whose name starts with
    /// `prefix`: the store changes between the vault's last read and its delete.
    pub fn before_delete(&self, prefix: &str, step: impl FnOnce() + Send + 'static) {
        *self.waiting.lock().unwrap() = Some((Call::Delete, prefix.to_owned(), Box::new(step)));
    }

    /// Runs `step` once, right before the next `get` of an object whose name starts with
    /// `prefix`: the store changes between two reads of the vault.
    pub fn before_get(&self, prefix: &str, step: impl FnOnce() + Send + 'static) {
        *self.waiting.lock().unwrap() = Some((Call::Get, prefix.to_owned(), Box::new(step)));
    }

    /// Runs `step` once, right after the next `get` of an object whose name starts with
    /// `prefix` was answered: the store changes after the vault read it and before it acts.
    pub fn after_get(&self, prefix: &str, step: impl FnOnce() + Send + 'static) {
        *self.after_get.lock().unwrap() = Some((prefix.to_owned(), Box::new(step)));
    }

    /// Runs `step` once, right before the next root unwrap: while one thread loads an org key.
    pub fn before_unwrap(&self, step: impl FnOnce() + Send + 'static) {
        *self.waiting.lock().unwrap() = Some((Call::Unwrap, String::new(), Box::new(step)));
    }

    /// The next `put` to an object whose name starts with `prefix` is written, and answered with
    /// [`KeyError::Unavailable`]: the store took the write and the answer was lost.
    pub fn lose_answer_of_put(&self, prefix: &str) {
        *self.lost_answer.lock().unwrap() = Some(prefix.to_owned());
    }

    fn due(&self, call: Call, name: &str) -> Option<Step> {
        let mut waiting = self.waiting.lock().unwrap();
        let matches = waiting
            .as_ref()
            .is_some_and(|(kind, prefix, _)| *kind == call && name.starts_with(prefix.as_str()));
        if matches {
            waiting.take().map(|(_, _, step)| step)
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
        if let Some(step) = self.due(Call::Unwrap, "") {
            step();
        }
        self.inner.unwrap(wrapped, aad)
    }

    fn current_root(&self) -> Result<RootVersion, KeyError> {
        self.inner.current_root()
    }

    fn get(&self, name: &ObjectName) -> Result<Option<Object>, KeyError> {
        if let Some(step) = self.due(Call::Get, name.as_str()) {
            step();
        }
        let read = self.inner.get(name);
        let mut after = self.after_get.lock().unwrap();
        let due = after
            .as_ref()
            .is_some_and(|(prefix, _)| name.as_str().starts_with(prefix.as_str()));
        let step = if due { after.take() } else { None };
        drop(after);
        if let Some((_, step)) = step {
            step();
        }
        read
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
        if let Some(step) = self.due(Call::Put, name.as_str()) {
            step();
        }
        let written = self.inner.put(name, bytes, pre)?;
        let mut lost = self.lost_answer.lock().unwrap();
        if lost
            .as_ref()
            .is_some_and(|prefix| name.as_str().starts_with(prefix.as_str()))
        {
            *lost = None;
            return Err(KeyError::Unavailable);
        }
        Ok(written)
    }

    fn delete(&self, name: &ObjectName, pre: DeleteIf) -> Result<(), KeyError> {
        if let Some(step) = self.due(Call::Delete, name.as_str()) {
            step();
        }
        self.inner.delete(name, pre)
    }

    fn list_page(
        &self,
        prefix: &str,
        token: Option<&str>,
        max: usize,
    ) -> Result<ListPage, KeyError> {
        self.lists.fetch_add(1, Ordering::SeqCst);
        self.inner.list_page(prefix, token, max)
    }

    fn ready(&self) -> Result<(), KeyError> {
        self.inner.ready()
    }
}
