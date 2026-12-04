//! Org key rotation: every data key re-wrapped, and at every crash point every active secret
//! still opens on every replica.
#![cfg(test)]

use bma_keysvc::KeyService;
use std::sync::{Arc, mpsc};

use bma_managed::testing::{Interposed, KEY_ID, World, activation, address, item, plain};
use bma_managed::{Limits, SealRequest, Sealed};
use bma_resolve::ManagedKeys;
use bma_types::Code;
use bma_vault::managed::ManagedAddress;

const VALUE: &[u8] = b"not-a-real-token-0001";

struct Org {
    active: Vec<(ManagedAddress, Sealed)>,
    candidate: (ManagedAddress, Sealed),
}

/// Two active secrets and one candidate in org 1, sealed on replica a; replica b is warm.
fn org(world: &World) -> Org {
    let now = world.clock.now();
    let active: Vec<_> = [address(1, 7, 1), address(1, 8, 1)]
        .into_iter()
        .map(|at| (at, world.seal_active(&world.a, at, &plain(VALUE, now))))
        .collect();
    let at = address(1, 9, 1);
    let candidate = (at, world.seal(&world.a, at, &plain(VALUE, now)));
    for (at, sealed) in &active {
        world
            .b
            .vault
            .open_managed(&item(*at, &sealed.envelope))
            .unwrap();
    }
    Org { active, candidate }
}

fn objects(world: &World, prefix: &str) -> Vec<Vec<u8>> {
    let keys = world.a.keys.as_ref();
    let listed = keys.list(prefix).unwrap();
    listed
        .iter()
        .map(|l| keys.get(&l.name).unwrap().unwrap().bytes)
        .collect()
}

/// Every active envelope opens on both warm replicas and on a cold one, data keys not cached.
fn all_open(world: &World, org: &Org) {
    let cold = world.cold_replica();
    for replica in [&world.a, &world.b, &cold] {
        for (at, sealed) in &org.active {
            replica.vault.evict(at.org, &[at.secret]).unwrap();
            let opened = replica.vault.open_managed(&item(*at, &sealed.envelope));
            assert!(opened.is_ok(), "{at:?}: {:?}", opened.err());
        }
    }
}

#[test]
fn rotation_rewraps_every_data_key_and_drops_the_old_org_key() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let org = org(&world);
    let org_id = org.candidate.0.org;
    let (keys_before, org_before) = (objects(&world, "dk/"), objects(&world, "orgkeys/"));

    let report = world.a.vault.rotate_org(org_id).unwrap();
    assert_eq!((report.rewrapped, report.unreadable), (3, 0));
    let (keys_after, org_after) = (objects(&world, "dk/"), objects(&world, "orgkeys/"));
    assert_eq!(keys_after.len(), 3);
    assert!(keys_after.iter().all(|wrap| !keys_before.contains(wrap)));
    assert_ne!(org_after, org_before);
    assert_eq!(
        org_after[0][1], 1,
        "one key in the object: the old one is gone"
    );

    // Other replicas held the old key in memory: they re-read when a data key does not open.
    world.clock.advance(10);
    all_open(&world, &org);
    // A stale replica seals under the key the store holds now, not the one it remembers.
    let (at, candidate) = &org.candidate;
    world.b.vault.activate(&activation(*at, candidate)).unwrap();
    let fresh = address(1, 10, 1);
    let sealed = world.seal_active(&world.b, fresh, &plain(VALUE, world.clock.now()));
    let cold = world.cold_replica();
    assert!(
        cold.vault
            .open_managed(&item(fresh, &sealed.envelope))
            .is_ok()
    );
    assert!(
        cold.vault
            .open_managed(&item(*at, &candidate.envelope))
            .is_ok()
    );
    // Rotating again makes another key: nothing is left of the first rotation to resume. Not
    // at once: the org's rotations are `rotate_interval_secs` apart, on any replica.
    assert_eq!(
        world.b.vault.rotate_org(org_id).unwrap_err(),
        Code::HelperBusy
    );
    world.clock.advance(Limits::default().rotate_interval_secs);
    let again = world.b.vault.rotate_org(org_id).unwrap();
    assert_eq!((again.rewrapped, again.complete), (4, true));
    assert_eq!(
        world.a.vault.rotate_org(address(5, 0, 1).org).unwrap_err(),
        Code::SecretNotFound
    );
}

#[test]
fn a_crash_at_any_point_of_a_rotation_leaves_every_secret_open_and_the_rotation_resumable() {
    let mut crashes = 0;
    for calls in 0.. {
        let dir = tempfile::tempdir().unwrap();
        let world = World::open(dir.path());
        let org = org(&world);
        let org_id = org.candidate.0.org;
        // The key service dies after `calls` calls of the rotation.
        world.a.keys.fail_after(calls);
        let crashed = world.a.vault.rotate_org(org_id);
        world.a.keys.heal();
        world.clock.advance(10);
        if crashed.is_ok() {
            all_open(&world, &org);
            break;
        }
        crashes += 1;
        assert_eq!(
            crashed.unwrap_err(),
            Code::SecretSourceUnavailable,
            "{calls}"
        );
        all_open(&world, &org);
        // A candidate sealed before the rotation still activates in the middle of it.
        let (at, candidate) = &org.candidate;
        world.clock.advance(10);
        world.b.vault.activate(&activation(*at, candidate)).unwrap();

        // Another replica finishes the rotation: no third key, the previous one dropped. The
        // crashed call never released its lease, so the resume waits for it to expire.
        world.clock.advance(Limits::default().rotate_interval_secs);
        world.b.vault.rotate_org(org_id).unwrap();
        assert_eq!(objects(&world, "orgkeys/")[0][1], 1, "{calls}");
        world.clock.advance(10);
        all_open(&world, &org);
        let cold = world.cold_replica();
        assert!(
            cold.vault
                .open_managed(&item(*at, &candidate.envelope))
                .is_ok(),
            "{calls}"
        );
    }
    // The org key check, the wrap, the first swap, the listing, three reads and three swaps of
    // data keys, the last swap: a crash was tried before each of them.
    assert!(crashes >= 10, "{crashes}");
}

#[test]
fn a_candidate_wrapped_under_the_old_key_during_a_rotation_is_rewrapped_when_it_activates() {
    let dir = tempfile::tempdir().unwrap();
    let world = Arc::new(World::open(dir.path()));
    let now = world.clock.now();
    world.seal_active(&world.a, address(1, 7, 1), &plain(VALUE, now));
    let at = address(1, 9, 1);
    let entry = world.entry(at, &plain(VALUE, now));

    // The sealer checks the org key (the old one), then stalls right before it writes its
    // candidate. The rotation starts, re-wraps what it lists, and stalls before its last swap.
    // Only then does the candidate land, under the old key, and get activated.
    let sealer_keys = Interposed::over(world.b.keys.clone());
    let sealer = world.vault_over(sealer_keys.clone());
    let (stalled, is_stalled) = mpsc::channel();
    let (go, may_go) = mpsc::channel::<()>();
    sealer_keys.before_put("dk/", move || {
        stalled.send(()).unwrap();
        may_go.recv().unwrap();
    });
    let rotator_keys = Interposed::over(world.a.keys.clone());
    let rotator = world.vault_over(rotator_keys.clone());
    let (sealed, was_sealed) = mpsc::channel::<Sealed>();
    let (kept, was_kept) = mpsc::channel::<Sealed>();

    std::thread::scope(|scope| {
        scope.spawn(|| {
            let request = SealRequest {
                address: at,
                key_id: KEY_ID,
                entry: &entry,
            };
            sealed.send(sealer.seal(&request).unwrap()).unwrap();
        });
        is_stalled.recv().unwrap();
        let (again, activator) = (rotator_keys.clone(), world.clone());
        rotator_keys.before_put("orgkeys/", move || {
            // The first swap is about to start the rotation; the step below runs before the
            // swap that ends it.
            again.before_put("orgkeys/", move || {
                go.send(()).unwrap();
                let candidate = was_sealed.recv().unwrap();
                let activated = activator.b.vault.activate(&activation(at, &candidate));
                activated.unwrap();
                let opened = activator
                    .b
                    .vault
                    .open_managed(&item(at, &candidate.envelope));
                assert!(opened.is_ok());
                kept.send(candidate).unwrap();
            });
        });
        let report = rotator.rotate_org(at.org).unwrap();
        // The rotation listed one data key: the candidate was not there yet.
        assert_eq!(report.rewrapped, 1);
    });
    let candidate = was_kept.recv().unwrap();
    assert_eq!(objects(&world, "orgkeys/")[0][1], 1, "the old key is gone");
    // The active version opens on a replica that never saw the old key.
    let cold = world.cold_replica();
    let opened = cold.vault.open_managed(&item(at, &candidate.envelope));
    assert!(opened.is_ok(), "{:?}", opened.err());
}

/// Review round 2 (A3): a candidate's age is its seal time, which a re-wrap carries along. An
/// app that asks for a rotation every few minutes used to keep a withheld candidate
/// activatable for ever, because every rotation rewrote the object and its date.
#[test]
fn rotations_do_not_keep_a_candidate_young() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let org = org(&world);
    let (at, candidate) = &org.candidate;
    for _ in 0..2 {
        world.clock.advance(7 * 60);
        assert!(world.a.vault.rotate_org(at.org).unwrap().complete);
    }
    // 14 minutes after its seal, re-wrapped a moment ago.
    assert_eq!(
        world
            .b
            .vault
            .activate(&activation(*at, candidate))
            .unwrap_err(),
        Code::SecretExpired
    );
    let swept = world.b.vault.sweep(None).unwrap();
    assert_eq!(swept.data_keys, 1, "the candidate, by its seal time");
    assert_eq!(objects(&world, "dk/").len(), 2, "the active keys stay");
    all_open(&world, &org);
}

/// Review round 2 (A8): a rotation has a deadline, and one that stopped at it resumes at once
/// without making a third key; a finished one holds the next off for the interval.
#[test]
fn a_rotation_stops_at_its_deadline_and_resumes_without_a_new_key() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let org = org(&world);
    let org_id = org.candidate.0.org;
    let asked = std::cell::Cell::new(0);
    let one = || asked.replace(asked.get() + 1) == 0;
    let stopped = world.a.vault.rotate_org_while(org_id, &one).unwrap();
    assert_eq!((stopped.rewrapped, stopped.complete), (1, false));
    let two_keys = objects(&world, "orgkeys/");
    assert_eq!(two_keys[0][1], 2, "the old key stays beside the new one");
    all_open(&world, &org);
    // The resume, on the other replica, with no wait: the same two keys, then one.
    let resumed = world.b.vault.rotate_org(org_id).unwrap();
    assert_eq!((resumed.rewrapped, resumed.complete), (2, true));
    assert_eq!(objects(&world, "orgkeys/")[0][1], 1);
    all_open(&world, &org);
    assert_eq!(
        world.a.vault.rotate_org(org_id).unwrap_err(),
        Code::HelperBusy
    );
}
