//! [`ObjectName`]: the name of one key store object, checked once.

use std::fmt;

use crate::error::KeyError;

/// The longest name, in bytes.
pub const MAX_NAME_BYTES: usize = 512;

/// A key store object name: non-empty segments of `[A-Za-z0-9._-]` joined by `/`, no `.` or `..`
/// segment, at most [`MAX_NAME_BYTES`] bytes. Names carry ids only, never a value.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectName(String);

impl ObjectName {
    /// Checks `name`. Anything else is [`KeyError::Invalid`].
    pub fn new(name: &str) -> Result<Self, KeyError> {
        if name.is_empty() || name.len() > MAX_NAME_BYTES || !name.split('/').all(valid_segment) {
            return Err(KeyError::Invalid);
        }
        Ok(Self(name.to_owned()))
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The segments, in order.
    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.0.split('/')
    }
}

fn valid_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

impl fmt::Display for ObjectName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ObjectName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}
