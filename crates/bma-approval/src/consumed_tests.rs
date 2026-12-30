//! A ledger whose disk refuses a commit: the file that was already replaced is put back.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use redb::backends::InMemoryBackend;
use redb::{BackendError, StorageBackend};

use super::*;
use crate::encoding::sha256_hex;

/// A disk that stops taking anything once `full` is set.
#[derive(Debug)]
struct Disk {
    holds: InMemoryBackend,
    full: Arc<AtomicBool>,
}

impl Disk {
    fn takes(&self) -> Result<(), BackendError> {
        if self.full.load(Ordering::SeqCst) {
            return Err(std::io::Error::from(std::io::ErrorKind::StorageFull).into());
        }
        Ok(())
    }
}

impl StorageBackend for Disk {
    fn len(&self) -> Result<u64, BackendError> {
        self.holds.len()
    }
    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError> {
        self.holds.read(offset, out)
    }
    fn set_len(&self, len: u64) -> Result<(), BackendError> {
        self.takes()?;
        self.holds.set_len(len)
    }
    fn sync_data(&self) -> Result<(), BackendError> {
        self.takes()?;
        self.holds.sync_data()
    }
    fn write(&self, offset: u64, data: &[u8]) -> Result<(), BackendError> {
        self.takes()?;
        self.holds.write(offset, data)
    }
}

/// What lies at the path after a second write whose commit the disk refused, when `write` left
/// `leaves` there and said it wrote `next`.
fn after_a_refused_commit(leaves: &str) -> String {
    let full = Arc::new(AtomicBool::new(false));
    let disk = Disk {
        holds: InMemoryBackend::new(),
        full: full.clone(),
    };
    let db = Database::builder().create_with_backend(disk).unwrap();
    let txn = db.begin_write().unwrap();
    txn.open_table(ANCHORS).unwrap();
    txn.commit().unwrap();
    let ledger = Consumed { db };
    let name = format!("bma-commit-{leaves}-{}", std::process::id());
    let dir = std::env::temp_dir().join(name);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("marks.json");
    let put = |text: &str| std::fs::write(&path, text).unwrap();
    let anchor = sha256_hex(b"first");
    let first = || {
        put("first");
        Some(anchor.clone())
    };
    let told = ledger.replace_anchored("marks.json", &path, None, first);
    assert_eq!(told, Ok(true));
    let next = || {
        full.store(true, Ordering::SeqCst);
        put(leaves);
        Some(sha256_hex(b"next"))
    };
    let told = ledger.replace_anchored("marks.json", &path, Some(&anchor), next);
    let left = std::fs::read_to_string(&path).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(told.is_err());
    left
}

#[test]
fn a_commit_the_disk_refuses_puts_the_file_before_it_back() {
    assert_eq!(after_a_refused_commit("next"), "first");
}

/// Somebody else's file came in its place meanwhile: it is not ours to undo.
#[test]
fn a_file_that_is_not_the_one_just_written_stays() {
    assert_eq!(after_a_refused_commit("theirs"), "theirs");
}
