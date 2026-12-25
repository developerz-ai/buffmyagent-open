//! Seal, activate, use: the happy path, and every way an entry or an envelope is refused.
#![cfg(test)]

use bma_managed::testing::{KEY_ID, USER, World, activation, address, item, plain};
use bma_managed::{SealForm, SealRequest, Sealed};
use bma_resolve::{ManagedKeys, VaultKind};
use bma_types::Code;
use bma_vault::Content;
use bma_vault::managed::{ManagedAddress, PointerState};

const VALUE: &[u8] = b"not-a-real-token-0001";

fn value_of(world: &World, at: ManagedAddress, sealed: &Sealed) -> Vec<u8> {
    let opened = world
        .b
        .vault
        .open_managed(&item(at, &sealed.envelope))
        .unwrap();
    let Content::Value(value) = opened.plain.content else {
        panic!("a managed item holds a value");
    };
    value.expose().to_vec()
}

#[test]
fn an_entry_is_sealed_activated_and_opened_on_another_replica() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let at = address(1, 7, 1);
    let sealed = world.seal(&world.a, at, &plain(VALUE, world.clock.now()));
    // A candidate opens nothing: there is no pointer yet.
    assert_eq!(
        world
            .b
            .vault
            .open_managed(&item(at, &sealed.envelope))
            .unwrap_err(),
        Code::SecretRevoked
    );
    assert_eq!(world.a.vault.active(at.org, at.secret).unwrap(), None);

    let pointer = world.a.vault.activate(&activation(at, &sealed)).unwrap();
    assert_eq!(pointer.version, 1);
    assert_eq!(pointer.dk_id, sealed.dk_id.to_hex());
    assert_eq!(pointer.state, PointerState::Active);
    assert_eq!(
        world.b.vault.active(at.org, at.secret).unwrap(),
        Some(pointer)
    );

    let opened = world
        .b
        .vault
        .open_managed(&item(at, &sealed.envelope))
        .unwrap();
    assert_eq!(opened.plain.binding.hosts, ["api.example.com"]);
    assert_eq!(opened.signed_gates, None);
    assert!(opened.extension_keys_sha256.is_empty());
    assert!(!format!("{opened:?}").contains("not-a-real"));
    assert_eq!(value_of(&world, at, &sealed), VALUE);
    // The sealed bytes hold no clear value.
    assert!(!sealed.envelope.windows(VALUE.len()).any(|w| w == VALUE));
    let metrics = world.b.vault.metrics();
    assert_eq!((metrics.opens, metrics.org_key_unwraps), (2, 1));
    assert_eq!(metrics.data_key_cache_hits, 1);
}

/// Every file under `dir`: the key store's objects.
fn objects(dir: &std::path::Path) -> std::collections::BTreeSet<std::path::PathBuf> {
    let mut found = std::collections::BTreeSet::new();
    let mut folders = vec![dir.to_owned()];
    while let Some(folder) = folders.pop() {
        for each in std::fs::read_dir(folder).unwrap() {
            let path = each.unwrap().path();
            match path.is_dir() {
                true => folders.push(path),
                false => drop(found.insert(path)),
            }
        }
    }
    found
}

#[test]
fn an_entry_is_sealed_only_when_its_own_person_posts_it() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let at = address(1, 7, 1);
    let entry = world.entry(at, &plain(VALUE, world.clock.now()));
    let posted_by = |person| {
        let request = SealRequest {
            address: at,
            key_id: KEY_ID,
            entry: &entry,
        };
        let form = SealForm {
            entered_by: person,
            ..SealForm::default()
        };
        let sealed = world.a.vault.seal_from(&request, &form);
        sealed.map_err(|refused| refused.code)
    };
    let before = objects(dir.path());
    for other in ["0192f0c0-4444-7000-8000-000000000005", ""] {
        assert_eq!(
            posted_by(Some(other)).unwrap_err(),
            Code::SecretBindingMismatch
        );
    }
    assert_eq!(objects(dir.path()), before, "nothing was written");
    // Nor is the entry spent: its person still posts it, once.
    posted_by(Some(USER)).unwrap();
    assert!(objects(dir.path()).len() > before.len());
    assert_eq!(
        posted_by(Some(USER)).unwrap_err(),
        Code::BrokerRequestReplayed
    );
}

#[test]
fn an_entry_seals_once_on_any_replica_and_only_for_what_it_names() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let at = address(1, 7, 1);
    let entry = world.entry(at, &plain(VALUE, world.clock.now()));
    let request = |address, key_id, entry| SealRequest {
        address,
        key_id,
        entry,
    };
    // Outer fields changed between browser and sidecar: another org, secret, version, key id.
    for other in [address(2, 7, 1), address(1, 8, 1), address(1, 7, 2)] {
        assert_eq!(
            world
                .a
                .vault
                .seal(&request(other, KEY_ID, &entry))
                .unwrap_err(),
            Code::SecretDecryptFailed
        );
    }
    assert_eq!(
        world
            .a
            .vault
            .seal(&request(at, "entry-of-the-app", &entry))
            .unwrap_err(),
        Code::SecretEntryKeyStale
    );
    let mut changed = entry.clone();
    *changed.last_mut().unwrap() ^= 1;
    assert_eq!(
        world
            .a
            .vault
            .seal(&request(at, KEY_ID, &changed))
            .unwrap_err(),
        Code::SecretDecryptFailed
    );
    // None of that consumed the entry.
    let first = world.a.vault.seal(&request(at, KEY_ID, &entry)).unwrap();
    for replica in [&world.a, &world.b] {
        assert_eq!(
            replica
                .vault
                .seal(&request(at, KEY_ID, &entry))
                .unwrap_err(),
            Code::BrokerRequestReplayed
        );
    }
    // The replays left no candidate behind: the first one is the only key object.
    let keys = world.a.keys.as_ref();
    let listed = bma_keysvc::KeyService::list(keys, "dk/").unwrap();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].name.as_str().ends_with(&first.dk_id.to_hex()));
}

#[test]
fn an_entry_is_refused_for_its_binding_its_age_and_a_version_that_cannot_activate() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let now = world.clock.now();
    let seal = |at: ManagedAddress, plain| {
        let entry = world.entry(at, &plain);
        world.a.vault.seal(&SealRequest {
            address: at,
            key_id: KEY_ID,
            entry: &entry,
        })
    };
    // A host pattern the broker refuses (slice 03): a wildcard over a public suffix.
    let mut wide = plain(VALUE, now);
    wide.binding.hosts = vec!["*.com".into()];
    assert_eq!(
        seal(address(1, 7, 1), wide).unwrap_err(),
        Code::HostUrlInvalid
    );
    // Typed 31 days ago, or two days from now.
    let old = plain(VALUE, now - 31 * 86_400);
    assert_eq!(
        seal(address(1, 7, 1), old).unwrap_err(),
        Code::SecretExpired
    );
    let future = plain(VALUE, now + 2 * 86_400);
    assert_eq!(
        seal(address(1, 7, 1), future).unwrap_err(),
        Code::SecretExpired
    );
    // Version 2 of a secret that has no version 1.
    let early = seal(address(1, 7, 2), plain(VALUE, now)).unwrap_err();
    assert_eq!(early, Code::SecretVersionConflict);
    // Nothing above wrote a key object or consumed a nonce.
    let keys = world.a.keys.as_ref();
    assert!(
        bma_keysvc::KeyService::list(keys, "dk/")
            .unwrap()
            .is_empty()
    );
    assert!(
        bma_keysvc::KeyService::list(keys, "consumed/")
            .unwrap()
            .is_empty()
    );
}

#[test]
fn an_envelope_opens_only_under_its_own_org_secret_and_version() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let now = world.clock.now();
    let home = address(1, 7, 1);
    let sealed = world.seal_active(&world.a, home, &plain(VALUE, now));
    // Org B has the same secret id, active, with its own key.
    let theirs = address(2, 7, 1);
    let other = world.seal_active(&world.a, theirs, &plain(b"not-a-real-token-0002", now));

    let open = |at, envelope: &[u8]| world.b.vault.open_managed(&item(at, envelope));
    // Org A's envelope under org B's id, under another secret, relabelled as version 2.
    for at in [theirs, address(1, 8, 1), address(1, 7, 2)] {
        assert_eq!(
            open(at, &sealed.envelope).unwrap_err(),
            Code::SecretDecryptFailed
        );
    }
    // Org B's envelope with org A's data key id spliced in: the pointer names another key.
    let mut spliced = other.envelope.clone();
    spliced[6..22].copy_from_slice(&sealed.dk_id.0);
    assert_eq!(open(theirs, &spliced).unwrap_err(), Code::SecretRevoked);
    // A changed byte of the ciphertext.
    let mut changed = sealed.envelope.clone();
    *changed.last_mut().unwrap() ^= 1;
    assert_eq!(open(home, &changed).unwrap_err(), Code::SecretDecryptFailed);
    // A private-vault item never opens here.
    let mut private = item(home, &sealed.envelope);
    private.vault = VaultKind::Private;
    assert_eq!(
        world.b.vault.open_managed(&private).unwrap_err(),
        Code::HelperRequired
    );
    assert!(open(home, &sealed.envelope).is_ok());
}

#[test]
fn a_pointer_whose_key_object_is_gone_does_not_open() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let at = address(1, 7, 1);
    let sealed = world.seal_active(&world.a, at, &plain(VALUE, world.clock.now()));
    let keys = world.a.keys.as_ref();
    let object = bma_keysvc::KeyService::list(keys, "dk/").unwrap().remove(0);
    bma_keysvc::KeyService::delete(keys, &object.name, bma_keysvc::DeleteIf::Any).unwrap();
    assert_eq!(
        world
            .b
            .vault
            .open_managed(&item(at, &sealed.envelope))
            .unwrap_err(),
        Code::SecretDecryptFailed
    );
}
