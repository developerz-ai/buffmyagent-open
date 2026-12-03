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
    // The directory was there before this run: left as it was found, with no enrolment in it.
    assert!(!enrolment.join("enrolment.json").exists());
    assert!(enrolment.join("consumed.redb").is_dir());
}

#[test]
fn two_racing_installs_of_one_slug_leave_one_whole_enrolment() {
    use std::sync::{Arc, Barrier};
    for _ in 0..8 {
        let world = Arc::new(World::new());
        let barrier = Arc::new(Barrier::new(2));
        let runs: Vec<_> = (0..2)
            .map(|_| {
                let (world, barrier) = (Arc::clone(&world), Arc::clone(&barrier));
                std::thread::spawn(move || {
                    let store = MemoryKeys::default();
                    barrier.wait();
                    let done = world.seed_into(&store, "acme", ORG_A, Vec::new(), None);
                    (done.is_ok(), store.holds_any())
                })
            })
            .collect();
        let results: Vec<(bool, Option<bool>)> =
            runs.into_iter().map(|r| r.join().unwrap()).collect();
        assert_eq!(
            results.iter().filter(|(ok, _)| *ok).count(),
            1,
            "{results:?}"
        );
        for (ok, holds) in &results {
            assert_eq!(*holds, Some(*ok), "only the winner keeps keys");
        }
        // The winner's enrolment is whole: it opens with its own keys.
        let winner_dir = world.dir.path().join("config/enrolments/acme");
        assert!(winner_dir.join("enrolment.json").exists());
    }
}
