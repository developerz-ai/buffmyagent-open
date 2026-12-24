//! [`Place`]: one server's place among the pool's 16, held until nothing of the server survives.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Releases one place of the pool exactly once.
pub struct Place(Option<Arc<AtomicUsize>>);

impl Place {
    /// Holds one place of `count`, already counted.
    #[must_use]
    pub fn held(count: Arc<AtomicUsize>) -> Self {
        Self(Some(count))
    }

    /// Gives the place back; a second call does nothing.
    pub fn release(&mut self) {
        if let Some(count) = self.0.take() {
            count.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.release();
    }
}
