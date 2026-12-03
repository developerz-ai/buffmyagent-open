//! `install` leaves nothing half-written when a key or a file cannot be written.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::atomic::{AtomicUsize, Ordering};

use bma_daemon::keystore::{KeyStore, MemoryKeys, StoreKind};
use bma_types::Code;
use support::{ORG_A, World};
use zeroize::Zeroizing;

/// A memory store that refuses its third write (the file MAC key).
#[derive(Default)]
struct ThirdPutFails {
    inner: MemoryKeys,
    puts: AtomicUsize,
}

impl KeyStore for ThirdPutFails {
    fn get(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, Code> {
        self.inner.get(account)
    }
    fn put(&self, account: &str, value: &[u8]) -> Result<(), Code> {
        if self.puts.fetch_add(1, Ordering::SeqCst) == 2 {
            return Err(Code::HelperKeystoreUnavailable);
        }
        self.inner.put(account, value)
    }
    fn delete(&self, account: &str) -> Result<(), Code> {
        self.inner.delete(account)
    }
    fn kind(&self) -> StoreKind {
        StoreKind::Memory
    }
    fn holds_any(&self) -> Option<bool> {
        self.inner.holds_any()
    }
}

#[test]
fn a_refused_key_write_removes_the_keys_already_stored() {
    let world = World::new();
    let store = ThirdPutFails::default();
    let refused = world.seed_into(&store, "acme", ORG_A, Vec::new(), None);
    assert_eq!(refused.err(), Some(Code::HelperKeystoreUnavailable));
    assert_eq!(store.holds_any(), Some(false));
    assert!(!world.dir.path().join("config/enrolments/acme").exists());
}

#[test]
fn a_refused_file_write_removes_the_keys() {
    let world = World::new();
    // A directory where the ledger file goes: the trust files cannot be written.
    let enrolment = world.dir.path().join("config/enrolments/acme");
    std::fs::create_dir_all(enrolment.join("consumed.redb")).unwrap();
    for dir in [
        world.dir.path().join("config"),
        world.dir.path().join("config/enrolments"),
        enrolment.clone(),
    ] {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let store = MemoryKeys::default();
    assert!(
        world
            .seed_into(&store, "acme", ORG_A, Vec::new(), None)
            .is_err()
    );
    assert_eq!(store.holds_any(), Some(false));
    assert!(!enrolment.exists());
}
