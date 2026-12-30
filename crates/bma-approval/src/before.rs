//! Undoing a write of a trust file: the file and its anchor in the ledger change together or not at
//! all, unless the power goes in between.

use std::io::Read;
use std::path::Path;
use std::{fs, io};

use crate::encoding::sha256_hex;
use crate::sealed::write_bytes;

/// The largest trust file read to be put back: past what the 200 rules of a full gate set take. No
/// larger one is ours.
const MAX_BYTES: u64 = 4 * 1024 * 1024;

/// What lay at a path before a write that may not be finished.
#[derive(Debug)]
pub(crate) struct Before<'a> {
    path: &'a Path,
    file: Option<Vec<u8>>,
}

impl<'a> Before<'a> {
    pub(crate) fn of(path: &'a Path) -> io::Result<Self> {
        let file = match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_file() => {
                // One more than allowed, which tells a larger one, also one that grows meanwhile.
                let mut file = Vec::new();
                let mut open = fs::File::open(path)?.take(MAX_BYTES + 1);
                open.read_to_end(&mut file)?;
                if file.len() as u64 > MAX_BYTES {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                Some(file)
            }
            Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        Ok(Self { path, file })
    }

    /// Whether it is the file `anchor` was recorded for, or no file with no anchor.
    pub(crate) fn has_anchor(&self, anchor: Option<&str>) -> bool {
        self.file.as_deref().map(sha256_hex).as_deref() == anchor
    }

    /// Puts it back, or removes what is there now when nothing lay there. The caller refuses the
    /// write either way: a disk that refuses this too leaves a file without its anchor, which reads
    /// as tampered, as after a power loss.
    pub(crate) fn put_back(self) {
        let _ = match self.file {
            Some(file) => write_bytes(self.path, &file),
            None => fs::remove_file(self.path),
        };
    }
}
