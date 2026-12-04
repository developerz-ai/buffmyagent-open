//! The values the key service passes: generations, objects, preconditions, wrapped keys, and the
//! clock objects are dated with.

use std::fmt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::name::ObjectName;

/// The store's version of one object. Every write gives a new one; a write never reuses one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Generation(pub u64);

/// One object as read. The bytes are wrapped keys or pointers, never a plaintext key; `Debug`
/// prints only their length all the same.
#[derive(Clone, PartialEq, Eq)]
pub struct Object {
    /// The content.
    pub bytes: Vec<u8>,
    /// The generation read.
    pub generation: Generation,
    /// When this generation was written, in unix seconds.
    pub created_at: u64,
}

impl fmt::Debug for Object {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Object")
            .field("bytes", &format_args!("<{} bytes>", self.bytes.len()))
            .field("generation", &self.generation)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// One object as a listing names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    /// The name.
    pub name: ObjectName,
    /// Its generation.
    pub generation: Generation,
    /// When this generation was written, in unix seconds.
    pub created_at: u64,
}

/// What must hold for a write to happen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Precondition {
    /// No object of that name exists.
    CreateOnly,
    /// The object exists at exactly this generation: compare-and-swap.
    Matches(Generation),
    /// Write whatever is there.
    Any,
}

/// The answer of a conditional read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fetched {
    /// The object is still at the generation the caller knows.
    Unchanged,
    /// The object is at another generation.
    Changed(Object),
    /// There is no object of that name.
    Missing,
}

/// A root key version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RootVersion(pub u32);

/// Bytes wrapped by the root key, with the version that wrapped them. Ciphertext; `Debug` prints
/// only the length.
#[derive(Clone, PartialEq, Eq)]
pub struct Wrapped {
    /// The root key version that wrapped them.
    pub root_version: RootVersion,
    /// The service's ciphertext.
    pub bytes: Vec<u8>,
}

impl fmt::Debug for Wrapped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Wrapped")
            .field("root_version", &self.root_version)
            .field("bytes", &format_args!("<{} bytes>", self.bytes.len()))
            .finish()
    }
}

/// Now, in unix seconds. A seam: tests age objects without sleeping.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// The system clock. A clock set before 1970 reads as 0.
#[must_use]
pub fn system_clock() -> Clock {
    Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_prints_lengths_not_bytes() {
        let wrapped = Wrapped {
            root_version: RootVersion(2),
            bytes: b"canary-bytes".to_vec(),
        };
        let object = Object {
            bytes: b"canary-bytes".to_vec(),
            generation: Generation(7),
            created_at: 1,
        };
        for text in [format!("{wrapped:?}"), format!("{object:?}")] {
            assert!(!text.contains("canary"), "{text}");
            assert!(text.contains("<12 bytes>"), "{text}");
        }
        assert!(system_clock()() > 1_700_000_000);
    }
}
