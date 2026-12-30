//! Undoing a write of a trust file: the file and its anchor in the ledger change together or not at
//! all, unless the power goes in between.

use std::path::Path;
use std::{fs, io};

use crate::sealed::{read_bytes, write_bytes};

/// What lay at a path before a write that may not be finished.
#[derive(Debug)]
pub(crate) struct Before<'a> {
    path: &'a Path,
    file: Option<Vec<u8>>,
}

impl<'a> Before<'a> {
    pub(crate) fn of(path: &'a Path) -> io::Result<Self> {
        let file = read_bytes(path)?;
        Ok(Self { path, file })
    }

    /// Puts it back, or removes what is there now when nothing lay there. The caller refuses the
    /// write either way: a disk that refuses this too leaves a file without its anchor, which reads
    /// as tampered, as after a power loss.
    pub(crate) fn put_back(self) {
        let now = read_bytes(self.path).ok().flatten();
        let _ = match self.file {
            before if before == now => Ok(()),
            Some(file) => write_bytes(self.path, &file),
            None => fs::remove_file(self.path),
        };
    }
}
