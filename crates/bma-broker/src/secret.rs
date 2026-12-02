//! [`SecretBytes`]: how a secret value lives in memory.
//!
//! A heap buffer, locked in memory where the system allows it, zeroed on drop. It has no
//! `Clone`, no `Debug`, no `Display` and no `Serialize`, so it cannot be copied, printed or
//! written by accident:
//!
//! ```compile_fail
//! let secret = bma_broker::SecretBytes::new(b"canary".to_vec());
//! let _ = format!("{:?}", secret);
//! ```
//!
//! ```compile_fail
//! let secret = bma_broker::SecretBytes::new(b"canary".to_vec());
//! let _copy = secret.clone();
//! ```
//!
//! ```compile_fail
//! let secret = bma_broker::SecretBytes::new(b"canary".to_vec());
//! let _ = format!("{}", secret);
//! ```
//!
//! ```compile_fail
//! let secret = bma_broker::SecretBytes::new(b"canary".to_vec());
//! let _ = serde_json::to_string(&secret);
//! ```
//!
//! [`SecretBytes::expose`] is the only reader. Clippy (`disallowed-methods`) refuses it outside
//! `inject.rs`, `redact.rs` and the resolver crates.

use std::sync::Once;

use zeroize::Zeroize;

static LOCK_REFUSED: Once = Once::new();

/// A secret value. See the module comment.
pub struct SecretBytes {
    // Declared first so it drops first: the pages are unlocked after `Drop` zeroed them and
    // before the buffer is freed.
    lock: Option<region::LockGuard>,
    bytes: Box<[u8]>,
}

impl SecretBytes {
    /// Takes the value. The vector's spare capacity, if any, is zeroed before it is freed, so no
    /// copy of the value is left behind.
    #[must_use]
    pub fn new(mut value: Vec<u8>) -> Self {
        let bytes: Box<[u8]> = if value.len() == value.capacity() {
            value.into_boxed_slice()
        } else {
            let copy = Box::from(value.as_slice());
            value.zeroize();
            copy
        };
        let lock = lock(&bytes);
        Self { lock, bytes }
    }

    /// The value's bytes. Allowed only in `inject.rs`, `redact.rs` and the resolver crates.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.bytes
    }

    /// The value's length in bytes. Not secret: the redactor and the seal rules read it.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// True for an empty value.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Whether the pages holding the value are locked in memory.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.lock.is_some()
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// Locks the pages under `bytes` (`mlock`, `VirtualLock`). Best effort: a system that refuses,
/// over its locked-memory limit for instance, is logged once and the value is kept unlocked.
fn lock(bytes: &[u8]) -> Option<region::LockGuard> {
    if bytes.is_empty() {
        return None;
    }
    match region::lock(bytes.as_ptr(), bytes.len()) {
        Ok(guard) => Some(guard),
        Err(_) => {
            LOCK_REFUSED.call_once(|| {
                tracing::warn!(target: "bma_broker::secret", "memory lock refused; secrets stay in pageable memory");
            });
            None
        }
    }
}
