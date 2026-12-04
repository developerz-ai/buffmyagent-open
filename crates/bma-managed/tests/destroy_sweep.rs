//! Destroy and the sweep: a destroyed secret opens nowhere and never comes back, and the sweep
//! deletes only what nothing names.
#![cfg(test)]

use bma_keysvc::KeyService;
use bma_managed::testing::{World, activation, address, item, plain};
use bma_managed::{OnceKind, SealRequest};
use bma_resolve::ManagedKeys;
use bma_types::Code;
use bma_vault::managed::PointerState;

const VALUE: &[u8] = b"not-a-real-token-0001";

fn count(world: &World, prefix: &str) -> usize {
    world.a.keys.list(prefix).unwrap().len()
}

#[test]
fn a_destroyed_secret_opens_on_no_warm_replica_and_never_activates_again() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let now = world.clock.now();
    let v1 = address(1, 7, 1);
    let v2 = address(1, 7, 2);
    let sealed = world.seal_active(&world.a, v1, &plain(VALUE, now));
    // A candidate of the next version is waiting, and both replicas have just used the secret.
    let pending = world.seal(&world.b, v2, &plain(VALUE, now));
    for replica in [&world.a, &world.b] {
        replica
            .vault
            .open_managed(&item(v1, &sealed.envelope))
            .unwrap();
    }

    assert!(world.a.vault.destroy(v1.org, v1.secret).unwrap());
    assert_eq!(count(&world, "dk/"), 0);
    let pointer = world.b.vault.active(v1.org, v1.secret).unwrap().unwrap();
    assert_eq!(
        (pointer.state, pointer.version),
        (PointerState::Destroyed, 1)
    );
    // The replica that destroyed refuses at once, the other within its 5 s, with its data key
    // still in memory: the pointer decides, not the cache.
    assert_eq!(
        world
            .a
            .vault
            .open_managed(&item(v1, &sealed.envelope))
            .unwrap_err(),
        Code::SecretRevoked
    );
    world.clock.advance(5);
    assert_eq!(
        world
            .b
            .vault
            .open_managed(&item(v1, &sealed.envelope))
            .unwrap_err(),
        Code::SecretRevoked
    );
    // Neither the waiting candidate, nor the old envelope, nor a new entry revives it.
    for (at, candidate) in [(v2, &pending), (v1, &sealed)] {
        assert_eq!(
            world
                .b
                .vault
                .activate(&activation(at, candidate))
                .unwrap_err(),
            Code::SecretRevoked
        );
    }
    let entry = world.entry(v2, &plain(VALUE, world.clock.now()));
    let again = SealRequest {
        address: v2,
        key_id: bma_managed::testing::KEY_ID,
        entry: &entry,
    };
    assert_eq!(world.a.vault.seal(&again).unwrap_err(), Code::SecretRevoked);
    // Idempotent: the second call finds nothing active and repeats the deletes.
    assert!(!world.b.vault.destroy(v1.org, v1.secret).unwrap());
    assert_eq!(world.a.vault.metrics().destroys, 1);
}

#[test]
fn destroy_repeats_its_deletes_after_a_crash_and_buries_a_secret_that_never_activated() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let now = world.clock.now();
    let v1 = address(1, 7, 1);
    world.seal_active(&world.a, v1, &plain(VALUE, now));
    // The key service dies after the pointer swap (read, swap): the key object is still there.
    world.a.keys.fail_after(2);
    assert_eq!(
        world.a.vault.destroy(v1.org, v1.secret).unwrap_err(),
        Code::SecretSourceUnavailable
    );
    world.a.keys.heal();
    assert_eq!(count(&world, "dk/"), 1);
    let pointer = world.b.vault.active(v1.org, v1.secret).unwrap().unwrap();
    assert_eq!(pointer.state, PointerState::Destroyed);
    assert!(!world.b.vault.destroy(v1.org, v1.secret).unwrap());
    assert_eq!(count(&world, "dk/"), 0);

    // A secret with a candidate and no pointer: destroyed all the same, for good.
    let fresh = address(1, 8, 1);
    let candidate = world.seal(&world.a, fresh, &plain(VALUE, now));
    assert!(!world.a.vault.destroy(fresh.org, fresh.secret).unwrap());
    assert_eq!(count(&world, "dk/"), 0);
    assert_eq!(
        world
            .a
            .vault
            .activate(&activation(fresh, &candidate))
            .unwrap_err(),
        Code::SecretRevoked
    );
}

#[test]
fn deleting_an_org_destroys_every_secret_and_its_key() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let now = world.clock.now();
    let mine = [address(1, 7, 1), address(1, 8, 1)];
    let sealed: Vec<_> = mine
        .iter()
        .map(|at| world.seal_active(&world.a, *at, &plain(VALUE, now)))
        .collect();
    let never = world.seal(&world.a, address(1, 9, 1), &plain(VALUE, now));
    let theirs = address(2, 7, 1);
    let kept = world.seal_active(&world.a, theirs, &plain(VALUE, now));
    world
        .b
        .vault
        .open_managed(&item(mine[0], &sealed[0].envelope))
        .unwrap();

    assert_eq!(world.a.vault.destroy_org(mine[0].org).unwrap(), 2);
    assert_eq!(count(&world, &format!("dk/{}/", mine[0].org)), 0);
    assert_eq!(count(&world, &format!("orgkeys/{}", mine[0].org)), 0);
    assert_eq!(count(&world, "orgkeys/"), 1);
    world.clock.advance(5);
    for (at, envelope) in mine.iter().zip(&sealed) {
        assert_eq!(
            world
                .b
                .vault
                .open_managed(&item(*at, &envelope.envelope))
                .unwrap_err(),
            Code::SecretRevoked
        );
    }
    // A backup of the candidate's envelope is unreadable: its key and the org's key are gone.
    assert_eq!(
        world
            .b
            .vault
            .activate(&activation(address(1, 9, 1), &never))
            .unwrap_err(),
        Code::SecretDecryptFailed
    );
    assert_eq!(world.a.vault.destroy_org(mine[0].org).unwrap(), 0);
    // The other org is untouched.
    assert!(
        world
            .b
            .vault
            .open_managed(&item(theirs, &kept.envelope))
            .is_ok()
    );
}

#[test]
fn the_sweep_deletes_old_markers_and_keeps_young_ones() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let now = world.clock.now();
    let at = address(1, 7, 1);
    world.seal_active(&world.a, at, &plain(VALUE, now));
    world
        .a
        .vault
        .consume_once(at.org, OnceKind::Approval, "nonce-1", now + 3600)
        .unwrap();
    assert_eq!(
        (count(&world, "consumed/"), count(&world, "approvals/")),
        (1, 1)
    );

    world.clock.advance(86_400 - 1);
    assert_eq!(world.a.vault.sweep(None).unwrap().markers, 0);
    world.clock.advance(1);
    let report = world.a.vault.sweep(Some(address(2, 0, 1).org)).unwrap();
    assert_eq!(report.markers, 0, "another org's sweep");
    assert_eq!(world.a.vault.sweep(None).unwrap().markers, 1);
    assert_eq!(
        (count(&world, "consumed/"), count(&world, "approvals/")),
        (1, 0)
    );
    // A consumed entry is kept for as long as `seal` would still take the entry: 31 days.
    world.clock.advance(30 * 86_400 - 1);
    assert_eq!(world.a.vault.sweep(None).unwrap().markers, 0);
    world.clock.advance(1);
    let report = world.a.vault.sweep(None).unwrap();
    assert_eq!((report.markers, report.data_keys), (1, 0));
    assert_eq!(count(&world, "dk/"), 1, "the pointer's key is never swept");
}
