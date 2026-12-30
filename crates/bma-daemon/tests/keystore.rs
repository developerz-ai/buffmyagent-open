//! Keystore backends: memory, the `keys.bin` fallback (mode 0600, refused when open to others),
//! and the three keys of an enrolment stored, read back and deleted.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::PermissionsExt;

use bma_daemon::keystore::{
    FileKeys, KEYS_FILE, KeyKind, KeyMaterial, KeyStore, MemoryKeys, StoreKind, account,
};
use bma_types::Code;
use bma_vault::hpke::Decapsulator;

fn round_trip(store: &dyn KeyStore) {
    assert!(store.get("org/h/identity").unwrap().is_none());
    store.put("org/h/identity", b"one").unwrap();
    store.put("org/h/identity", b"two").unwrap();
    assert_eq!(
        store.get("org/h/identity").unwrap().unwrap().as_slice(),
        b"two"
    );
    store.delete("org/h/identity").unwrap();
    store.delete("org/h/identity").unwrap();
    assert!(store.get("org/h/identity").unwrap().is_none());
}

#[test]
fn memory_and_file_round_trip() {
    round_trip(&MemoryKeys::default());
    let dir = tempfile::tempdir().unwrap();
    let file = FileKeys::create(&dir.path().join("c")).unwrap();
    assert_eq!(file.kind(), StoreKind::File);
    round_trip(&file);
    let mode = std::fs::metadata(dir.path().join("c").join(KEYS_FILE))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn a_key_file_open_to_others_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    FileKeys::create(&dir.path().join("c")).unwrap();
    let path = dir.path().join("c").join(KEYS_FILE);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        FileKeys::open(&dir.path().join("c")).err(),
        Some(Code::HelperKeystoreUnavailable)
    );
    // A link in its place is refused too.
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", &path).unwrap();
    assert_eq!(
        FileKeys::open(&dir.path().join("c")).err(),
        Some(Code::HelperKeystoreUnavailable)
    );
}

#[test]
fn open_prefers_an_existing_key_file() {
    let dir = tempfile::tempdir().unwrap();
    FileKeys::create(&dir.path().join("c"))
        .unwrap()
        .put("org/h/vault", b"v")
        .unwrap();
    let opened = bma_daemon::keystore::open(&dir.path().join("c")).unwrap();
    assert_eq!(opened.get("org/h/vault").unwrap().unwrap().as_slice(), b"v");
    // `keys.bin` holds a key: `file` alone, or `os+file` where an OS keystore answers too.
    assert!(matches!(opened.kind(), StoreKind::File | StoreKind::Both));
}

#[test]
fn an_enrolments_keys_are_stored_read_and_deleted() {
    let store = MemoryKeys::default();
    let material = KeyMaterial::generate().unwrap();
    material.store(&store, "org-1", "h-1").unwrap();
    assert!(
        store
            .get(&account("org-1", "h-1", KeyKind::Vault))
            .unwrap()
            .is_some()
    );
    let back = KeyMaterial::load(&store, "org-1", "h-1")
        .unwrap()
        .keys()
        .unwrap();
    let original = material.keys().unwrap();
    assert_eq!(back.vault.public_key(), original.vault.public_key());
    assert_eq!(back.identity.id(), original.identity.id());
    assert_eq!(format!("{material:?}"), "KeyMaterial(..)");
    // Another helper's account holds nothing.
    assert_eq!(
        KeyMaterial::load(&store, "org-1", "h-2").err(),
        Some(Code::HelperEnrolmentInvalid)
    );
    KeyMaterial::delete(&store, "org-1", "h-1").unwrap();
    assert!(KeyMaterial::load(&store, "org-1", "h-1").is_err());
}

#[test]
fn the_first_headless_enrolment_creates_a_private_config_directory() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("new/config");
    let keys = FileKeys::create(&config).unwrap();
    keys.put("org/h/vault", b"v").unwrap();
    let mode = std::fs::metadata(&config).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
}

#[test]
fn an_account_is_read_from_either_store() {
    use std::sync::Arc;
    let file = Arc::new(MemoryKeys::default());
    let os = Arc::new(MemoryKeys::default());
    file.put("org/old/vault", b"from-file").unwrap();
    os.put("org/new/vault", b"from-os").unwrap();
    let both = bma_daemon::keystore::Fallback {
        first: file.clone(),
        then: Some(os.clone()),
    };
    assert_eq!(
        both.get("org/old/vault").unwrap().unwrap().as_slice(),
        b"from-file"
    );
    assert_eq!(
        both.get("org/new/vault").unwrap().unwrap().as_slice(),
        b"from-os"
    );
    both.put("org/third/vault", b"x").unwrap();
    assert!(os.get("org/third/vault").unwrap().is_some());
    both.delete("org/old/vault").unwrap();
    both.delete("org/new/vault").unwrap();
    assert!(both.get("org/old/vault").unwrap().is_none());
    assert!(both.get("org/new/vault").unwrap().is_none());
}

#[test]
fn two_writers_of_one_key_file_lose_nothing() {
    let dir = tempfile::tempdir().unwrap();
    FileKeys::create(&dir.path().join("c")).unwrap();
    let writers: Vec<_> = (0..4)
        .map(|w| {
            let path = dir.path().join("c");
            std::thread::spawn(move || {
                // Each its own handle, as two processes would have.
                let keys = FileKeys::open(&path).unwrap();
                for n in 0..25 {
                    keys.put(&format!("org/w{w}/{n}"), b"k").unwrap();
                }
            })
        })
        .collect();
    for writer in writers {
        writer.join().unwrap();
    }
    let keys = FileKeys::open(&dir.path().join("c")).unwrap();
    for w in 0..4 {
        for n in 0..25 {
            assert!(
                keys.get(&format!("org/w{w}/{n}")).unwrap().is_some(),
                "w{w}/{n} lost"
            );
        }
    }
}

#[test]
fn unenroll_enrolments_with_state_on_config_removes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("c");
    let enrolled = config.join("enrolments/acme");
    std::fs::create_dir_all(&enrolled).unwrap();
    std::fs::write(enrolled.join("pins.json"), b"kept").unwrap();
    let layout = bma_daemon::Layout::new(&config, &config);
    let store = MemoryKeys::default();
    assert!(bma_daemon::install::remove(&layout, &store, "enrolments").is_err());
    assert_eq!(std::fs::read(enrolled.join("pins.json")).unwrap(), b"kept");
}

#[test]
fn stale_temporary_key_files_are_removed_and_links_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("c");
    FileKeys::create(&config).unwrap();
    let stale = config.join("keys.bin.4242.7.tmp");
    std::fs::write(&stale, b"left by a crash").unwrap();
    let outside = dir.path().join("outside");
    std::fs::write(&outside, b"not ours").unwrap();
    let link = config.join("keys.bin.9.tmp");
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    let keys = FileKeys::open(&config).unwrap();
    keys.put("org/h/vault", b"v").unwrap();
    assert!(!stale.exists(), "the stale file is gone");
    assert!(std::fs::symlink_metadata(&link).is_ok(), "the link is left");
    assert_eq!(std::fs::read(&outside).unwrap(), b"not ours");
    let leftovers: Vec<_> = std::fs::read_dir(&config)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".tmp") && n != "keys.bin.9.tmp")
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

/// An OS keystore that refuses every write.
struct Refusing;

impl KeyStore for Refusing {
    fn get(&self, _: &str) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, Code> {
        Ok(None)
    }
    fn put(&self, _: &str, _: &[u8]) -> Result<(), Code> {
        Err(Code::HelperKeystoreUnavailable)
    }
    fn delete(&self, _: &str) -> Result<(), Code> {
        Ok(())
    }
    fn kind(&self) -> StoreKind {
        StoreKind::Os
    }
}

#[test]
fn a_refused_os_write_lands_in_the_key_file_and_kind_tells_the_truth() {
    use std::sync::Arc;
    let file = Arc::new(MemoryKeys::default());
    let both = bma_daemon::keystore::Fallback {
        first: file.clone(),
        then: Some(Arc::new(Refusing)),
    };
    assert_eq!(
        both.kind(),
        StoreKind::Os,
        "an empty key file: the OS store alone"
    );
    both.put("org/h/vault", b"v").unwrap();
    assert_eq!(file.get("org/h/vault").unwrap().unwrap().as_slice(), b"v");
    assert_eq!(both.kind(), StoreKind::Both);
    let alone = bma_daemon::keystore::Fallback {
        first: file,
        then: None,
    };
    assert_eq!(alone.kind(), StoreKind::Memory);
}

#[test]
fn a_key_written_again_to_the_os_store_is_never_read_stale_from_the_key_file() {
    use std::sync::Arc;
    let (file, os) = (
        Arc::new(MemoryKeys::default()),
        Arc::new(MemoryKeys::default()),
    );
    file.put("org/h/vault", b"old").unwrap();
    let both = bma_daemon::keystore::Fallback {
        first: file.clone(),
        then: Some(os.clone()),
    };
    both.put("org/h/vault", b"new").unwrap();
    assert_eq!(both.get("org/h/vault").unwrap().unwrap().as_slice(), b"new");
    assert!(
        file.get("org/h/vault").unwrap().is_none(),
        "the old copy is gone"
    );
    assert_eq!(os.get("org/h/vault").unwrap().unwrap().as_slice(), b"new");
}

/// A key or a pause that a power loss could still undo is not reported as kept.
#[test]
fn a_file_whose_folder_cannot_be_synced_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let rights = |mode| std::fs::Permissions::from_mode(mode);
    // Files can be made and renamed in it, and it cannot be opened.
    std::fs::set_permissions(dir.path(), rights(0o300)).unwrap();
    let readable = std::fs::File::open(dir.path()).is_ok();
    let written = bma_daemon::keyfile::write_private(&dir.path().join("paused"), b"local-1");
    std::fs::set_permissions(dir.path(), rights(0o700)).unwrap();
    // Root opens every folder: nothing to refuse there.
    assert_eq!(written.is_ok(), readable);
}
