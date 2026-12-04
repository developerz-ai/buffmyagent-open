//! Retirement as every replica enforces it without the app: the old envelope refused within the
//! reuse window, at once after an eviction, and a withheld activation that changes nothing.
#![cfg(test)]

use bma_keysvc::KeyService;
use bma_managed::Limits;
use bma_managed::testing::{World, activation, address, item, plain};
use bma_resolve::ManagedKeys;
use bma_types::Code;

const VALUE: &[u8] = b"not-a-real-token-0001";
const NEXT: &[u8] = b"not-a-real-token-0002";

fn key_objects(world: &World) -> Vec<String> {
    let listed = world.a.keys.list("dk/").unwrap();
    listed.iter().map(|l| l.name.as_str().to_owned()).collect()
}

#[test]
fn a_warm_replica_refuses_the_old_envelope_within_five_seconds_and_at_once_after_evict() {
    let dir = tempfile::tempdir().unwrap();
    // The spec's allowance, which an embedder asks for: the default reads on every call.
    let limits = Limits {
        pointer_reuse_secs: 5,
        ..Limits::default()
    };
    let world = World::with_limits(dir.path(), limits);
    let now = world.clock.now();
    let v1 = address(1, 7, 1);
    let v2 = address(1, 7, 2);
    let old = world.seal_active(&world.a, v1, &plain(VALUE, now));
    let other = address(1, 8, 1);
    let other_old = world.seal_active(&world.a, other, &plain(VALUE, now));
    // Both replicas are warm: each has just used both secrets.
    for replica in [&world.a, &world.b] {
        replica
            .vault
            .open_managed(&item(v1, &old.envelope))
            .unwrap();
        let used = item(other, &other_old.envelope);
        replica.vault.open_managed(&used).unwrap();
    }
    let new = world.seal_active(&world.a, v2, &plain(NEXT, now));
    world.seal_active(&world.a, address(1, 8, 2), &plain(NEXT, now));

    // `evict` makes it immediate, for the secret it names.
    world.b.vault.evict(other.org, &[other.secret]).unwrap();
    assert_eq!(
        world
            .b
            .vault
            .open_managed(&item(other, &other_old.envelope))
            .unwrap_err(),
        Code::SecretRevoked
    );
    let old_on = |replica: &bma_managed::testing::Replica| {
        replica.vault.open_managed(&item(v1, &old.envelope))
    };
    // The replica that activated refuses at once. The other one reads the pointer again at the
    // latest 5 s after its last read (step 5), with no call from the app.
    assert_eq!(old_on(&world.a).unwrap_err(), Code::SecretRevoked);
    world.clock.advance(4);
    assert!(old_on(&world.b).is_ok(), "inside the 5 s reuse window");
    world.clock.advance(1);
    assert_eq!(old_on(&world.b).unwrap_err(), Code::SecretRevoked);
    assert!(world.b.vault.open_managed(&item(v2, &new.envelope)).is_ok());
}

#[test]
fn by_default_every_replica_refuses_at_once() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(Limits::default().pointer_reuse_secs, 0);
    let world = World::open(dir.path());
    let now = world.clock.now();
    let v1 = address(1, 7, 1);
    let old = world.seal_active(&world.a, v1, &plain(VALUE, now));
    world
        .b
        .vault
        .open_managed(&item(v1, &old.envelope))
        .unwrap();
    world.seal_active(&world.a, address(1, 7, 2), &plain(NEXT, now));
    assert_eq!(
        world
            .b
            .vault
            .open_managed(&item(v1, &old.envelope))
            .unwrap_err(),
        Code::SecretRevoked
    );
}

#[test]
fn a_withheld_activation_keeps_the_old_version_and_the_candidate_is_swept() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let now = world.clock.now();
    let v1 = address(1, 7, 1);
    let v2 = address(1, 7, 2);
    let old = world.seal_active(&world.a, v1, &plain(VALUE, now));
    let pointer = world.a.vault.active(v1.org, v1.secret).unwrap();
    // The app stores the new envelope and never calls activate.
    let new = world.seal(&world.a, v2, &plain(NEXT, now));
    for replica in [&world.a, &world.b] {
        assert!(replica.vault.open_managed(&item(v1, &old.envelope)).is_ok());
        assert_eq!(
            replica
                .vault
                .open_managed(&item(v2, &new.envelope))
                .unwrap_err(),
            Code::SecretRevoked
        );
    }
    // Young candidates stay; the pointer's own key stays however old it is.
    world.clock.advance(599);
    assert_eq!(world.b.vault.sweep(None).unwrap().data_keys, 0);
    // Past 8 minutes a candidate is no longer taken: the sweep may be on its way.
    assert_eq!(
        world.a.vault.activate(&activation(v2, &new)).unwrap_err(),
        Code::SecretExpired
    );
    world.clock.advance(1);
    assert_eq!(world.b.vault.sweep(Some(v1.org)).unwrap().data_keys, 1);
    let left = key_objects(&world);
    assert_eq!(left.len(), 1);
    assert!(left[0].ends_with(&old.dk_id.to_hex()));
    assert_eq!(world.a.vault.active(v1.org, v1.secret).unwrap(), pointer);
    // The sweep fenced the candidate before it deleted it: an activation reads a loss.
    assert_eq!(
        world.a.vault.activate(&activation(v2, &new)).unwrap_err(),
        Code::SecretVersionConflict
    );
    assert!(world.b.vault.open_managed(&item(v1, &old.envelope)).is_ok());
    assert_eq!(world.b.vault.metrics().swept, 1);
}
