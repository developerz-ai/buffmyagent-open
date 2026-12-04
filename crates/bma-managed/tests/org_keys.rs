//! Org keys: one per org however many replicas race, 5 minutes in memory, the unwrap limits of
//! step 8, and the lazy re-wrap under a newer root.
#![cfg(test)]

use bma_keysvc::KeyService;
use bma_keysvc::fake::Op;
use bma_managed::testing::{World, activation, address, item, plain};
use bma_resolve::ManagedKeys;
use bma_types::Code;

const VALUE: &[u8] = b"not-a-real-token-0001";

#[test]
fn two_replicas_racing_an_orgs_first_seal_make_one_org_key() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let now = world.clock.now();
    let (one, two) = (address(1, 7, 1), address(1, 8, 1));
    // Entries are made first: the race is between the two seals only.
    let plains = [plain(VALUE, now), plain(VALUE, now)];
    let (from_a, from_b) = std::thread::scope(|scope| {
        let a = scope.spawn(|| world.seal(&world.a, one, &plains[0]));
        let b = scope.spawn(|| world.seal(&world.b, two, &plains[1]));
        (a.join().unwrap(), b.join().unwrap())
    });
    assert_eq!(world.a.keys.list("orgkeys/").unwrap().len(), 1);
    // Each candidate opens on the replica that did not seal it: both wrapped under the one key.
    world.b.vault.activate(&activation(one, &from_a)).unwrap();
    world.a.vault.activate(&activation(two, &from_b)).unwrap();
    assert!(
        world
            .b
            .vault
            .open_managed(&item(one, &from_a.envelope))
            .is_ok()
    );
    assert!(
        world
            .a
            .vault
            .open_managed(&item(two, &from_b.envelope))
            .is_ok()
    );
}

#[test]
fn an_org_key_stays_in_memory_five_minutes_and_is_loaded_once_per_ten_seconds() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let at = address(1, 7, 1);
    let sealed = world.seal_active(&world.a, at, &plain(VALUE, world.clock.now()));
    let used = item(at, &sealed.envelope);
    let unwraps = || world.b.keys.count(Op::Unwrap, "{\"org\"");
    // The data key is dropped each time, so every open needs the org key again.
    let open = || {
        world.b.vault.evict(at.org, &[at.secret]).unwrap();
        world.b.vault.open_managed(&used)
    };
    open().unwrap();
    assert_eq!(unwraps(), 1);
    world.clock.advance(299);
    open().unwrap();
    assert_eq!(unwraps(), 1, "still in memory");
    assert_eq!(world.b.vault.metrics().org_key_cache_hits, 1);
    world.clock.advance(1);
    open().unwrap();
    assert_eq!(unwraps(), 2, "out of memory after 5 minutes");

    // Beyond the cache: one load of an org's key per 10 s. The refusal is counted, and it asks
    // the key service for nothing.
    world.b.vault.evict_org(at.org).unwrap();
    world.clock.advance(9);
    assert_eq!(open().unwrap_err(), Code::HelperBusy);
    assert_eq!(world.b.vault.metrics().rate_limited, 1);
    assert_eq!(unwraps(), 2);
    world.clock.advance(1);
    open().unwrap();
    assert_eq!(unwraps(), 3);
    assert_eq!(world.b.vault.metrics().org_key_unwraps, 3);
}

#[test]
fn twenty_org_keys_are_unwrapped_a_second_over_all_orgs() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let now = world.clock.now();
    // The sealing replica makes each org's key and unwraps nothing.
    let sealed: Vec<_> = (1..=21)
        .map(|org| {
            let at = address(org, 7, 1);
            (at, world.seal_active(&world.a, at, &plain(VALUE, now)))
        })
        .collect();
    assert_eq!(world.a.vault.metrics().org_key_unwraps, 0);
    let open = |n: usize| {
        world
            .b
            .vault
            .open_managed(&item(sealed[n].0, &sealed[n].1.envelope))
    };
    for n in 0..20 {
        open(n).unwrap();
    }
    assert_eq!(open(20).unwrap_err(), Code::HelperBusy);
    assert_eq!(world.b.vault.metrics().rate_limited, 1);
    world.clock.advance(1);
    open(20).unwrap();
    assert_eq!(world.b.keys.count(Op::Unwrap, "{\"org\""), 21);
}

#[test]
fn an_org_key_under_an_old_root_is_wrapped_again_on_its_next_use() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let at = address(1, 7, 1);
    let sealed = world.seal_active(&world.a, at, &plain(VALUE, world.clock.now()));
    let name = bma_keysvc::ObjectName::new(&format!("orgkeys/{}", at.org)).unwrap();
    let root_of = || {
        let object = world.a.keys.get(&name).unwrap().unwrap();
        // format, count, length (2), then the root version of the current key.
        (
            u32::from_be_bytes(object.bytes[4..8].try_into().unwrap()),
            object.generation,
        )
    };
    let (before, generation) = root_of();
    assert_eq!(before, 1);
    assert_eq!(world.a.keys.rotate_root().unwrap().0, 2);

    // A replica that loads the key finds the newer root and re-wraps: once.
    let first = world.cold_replica();
    first
        .vault
        .open_managed(&item(at, &sealed.envelope))
        .unwrap();
    assert_eq!(first.vault.metrics().root_rewraps, 1);
    let (after, moved) = root_of();
    assert_eq!(after, 2);
    assert_ne!(moved, generation);
    world.clock.advance(10);
    let second = world.cold_replica();
    second
        .vault
        .open_managed(&item(at, &sealed.envelope))
        .unwrap();
    assert_eq!(second.vault.metrics().root_rewraps, 0);
    assert_eq!(root_of(), (2, moved));
    // The replica that sealed still has the key in memory and still opens.
    assert!(
        world
            .a
            .vault
            .open_managed(&item(at, &sealed.envelope))
            .is_ok()
    );
}
