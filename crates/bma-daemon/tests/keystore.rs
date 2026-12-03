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
    let file = FileKeys::create(dir.path()).unwrap();
    assert_eq!(file.kind(), StoreKind::File);
    round_trip(&file);
    let mode = std::fs::metadata(dir.path().join(KEYS_FILE))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn a_key_file_open_to_others_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    FileKeys::create(dir.path()).unwrap();
    let path = dir.path().join(KEYS_FILE);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        FileKeys::open(dir.path()).err(),
        Some(Code::HelperKeystoreUnavailable)
    );
    // A link in its place is refused too.
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", &path).unwrap();
    assert_eq!(
        FileKeys::open(dir.path()).err(),
        Some(Code::HelperKeystoreUnavailable)
    );
}

#[test]
fn open_prefers_an_existing_key_file() {
    let dir = tempfile::tempdir().unwrap();
    FileKeys::create(dir.path()).unwrap();
    assert_eq!(
        bma_daemon::keystore::open(dir.path()).unwrap().kind(),
        StoreKind::File
    );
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
