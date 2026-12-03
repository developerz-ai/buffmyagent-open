//! The path a refusal names (`arguments.n[0]`), built only when a refusal is made. Each level
//! borrows its parent, so walking a document costs nothing per element.

use std::fmt;

use crate::fault::Fault;

/// A place in a JSON value: the root's name, then member keys and array indexes.
#[derive(Clone, Copy)]
pub(crate) enum Path<'a> {
    Root(&'a str),
    Key(&'a Path<'a>, &'a str),
    /// A key as the reader holds it, UTF-16, written lossily.
    Units(&'a Path<'a>, &'a [u16]),
    Index(&'a Path<'a>, usize),
}

impl Path<'_> {
    /// The refusal of this place for breaking `reason`.
    pub(crate) fn fault(&self, reason: impl Into<String>) -> Fault {
        Fault::new(self.to_string(), reason)
    }
}

impl fmt::Display for Path<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Path::Root(name) => formatter.write_str(name),
            Path::Key(parent, key) => write!(formatter, "{parent}.{key}"),
            Path::Units(parent, key) => {
                write!(formatter, "{parent}.{}", String::from_utf16_lossy(key))
            }
            Path::Index(parent, index) => write!(formatter, "{parent}[{index}]"),
        }
    }
}
