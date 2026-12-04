//! Deletes pinned to a generation, and a sweep that reads its prefixes page by page: an object
//! written after the sweep or a lease read it survives, a store of any size is swept in bounded
//! runs, and a name that is not ours never stops a sweep.
#![cfg(test)]

use std::sync::{Arc, mpsc};

use bma_keysvc::KeyService;
use bma_managed::testing::{Interposed, World, activation, address, item, plain};
use bma_managed::{Limits, OnceKind};
use bma_resolve::ManagedKeys;
use bma_types::Code;

const VALUE: &[u8] = b"not-a-real-token-0001";

fn count(world: &World, prefix: &str) -> usize {
    world.a.keys.list(prefix).unwrap().len()
}

/// The race: the sweep finds an old candidate C that the pointer does not name; a replica whose
/// clock is behind still takes C as inside its window and an activation there names it, all
/// before the sweep gets to its first write. (A rotation no longer makes a candidate young: its
/// age is the seal time it carries.) The sweep's fence is a compare-and-swap on the pointer it read, so it
/// loses, and C is spared: the pointer must not end up naming a deleted key.
#[test]
fn the_sweep_spares_a_candidate_rewrapped_and_activated_after_its_listing() {
    let dir = tempfile::tempdir().unwrap();
    let world = Arc::new(World::open(dir.path()));
    let at = address(1, 9, 1);
    let candidate = world.seal(&world.a, at, &plain(VALUE, world.clock.now()));
    world.clock.advance(Limits::default().candidate_ttl_secs);

    let stalled = Interposed::over(world.a.keys.clone());
    let sweeper = world.vault_over(stalled.clone());
    let (other, winner) = (world.clone(), candidate.clone());
    stalled.before_put("abandoned/", move || {
        let late = other.clock.now();
        other
            .clock
            .set(late - Limits::default().candidate_ttl_secs + 60);
        other.b.vault.activate(&activation(at, &winner)).unwrap();
        other.clock.set(late);
    });
    let report = sweeper.sweep(None).unwrap();

    assert_eq!(report.data_keys, 0, "the activated candidate was spared");
    assert_eq!(count(&world, "dk/"), 1);
    let cold = world.cold_replica();
    assert!(
        cold.vault
            .open_managed(&item(at, &candidate.envelope))
            .is_ok()
    );
    // It is the pointer's now: the next sweeps keep it for good, and the tombstone the lost
    // fence left behind goes, since the pointer reached its version.
    world.clock.advance(Limits::default().candidate_ttl_secs);
    assert_eq!(sweeper.sweep(None).unwrap().data_keys, 0);
    assert_eq!((count(&world, "dk/"), count(&world, "abandoned/")), (1, 0));
}

/// The other order: the sweep's fence lands first. An activation that was about to name the
/// candidate, on a replica that read the pointer before the fence, loses its swap and is
/// refused, and only then is the key deleted. Before the fence the delete was unconditional and
/// the pointer could come to name a key that was gone.
#[test]
fn a_candidate_the_sweep_fenced_can_never_activate() {
    let dir = tempfile::tempdir().unwrap();
    let world = Arc::new(World::open(dir.path()));
    let v1 = address(1, 9, 1);
    let v2 = address(1, 9, 2);
    let active = world.seal_active(&world.a, v1, &plain(VALUE, world.clock.now()));
    let candidate = world.seal(&world.a, v2, &plain(VALUE, world.clock.now()));
    world.clock.advance(Limits::default().candidate_ttl_secs);

    // The slow activation gets to the candidate only while the sweep is between its fence and
    // its delete: it finds the tombstone before it looks at the candidate's age.
    let stalled = Interposed::over(world.a.keys.clone());
    let sweeper = world.vault_over(stalled.clone());
    let (other, late) = (world.clone(), candidate.clone());
    let (send, activated) = mpsc::channel();
    stalled.before_delete("dk/", move || {
        send.send(other.b.vault.activate(&activation(v2, &late)))
            .unwrap();
    });
    let report = sweeper.sweep(None).unwrap();

    assert_eq!(
        activated.recv().unwrap().unwrap_err(),
        Code::SecretVersionConflict
    );
    assert_eq!(report.data_keys, 1);
    assert_eq!(sweeper.metrics().sweep_fenced, 1);
    // The pointer still names version 1, and its key is there.
    let pointer = world.b.vault.active(v1.org, v1.secret).unwrap().unwrap();
    assert_eq!(pointer.version, 1);
    let cold = world.cold_replica();
    assert!(cold.vault.open_managed(&item(v1, &active.envelope)).is_ok());
    assert!(
        cold.vault
            .open_managed(&item(v2, &candidate.envelope))
            .is_err()
    );
}

/// A holder whose lease expired and was taken over between its release's read and its delete
/// does not remove the new holder's lease.
#[test]
fn a_late_release_does_not_remove_the_lease_that_took_over() {
    let dir = tempfile::tempdir().unwrap();
    let world = Arc::new(World::open(dir.path()));
    let org = address(1, 0, 1).org;
    let stalled = Interposed::over(world.a.keys.clone());
    let late = world.vault_over(stalled.clone());
    let first = late.acquire_lease(org, "refresh", 90).unwrap();
    world.clock.advance(91);

    let (other, (send, taken)) = (world.clone(), mpsc::channel());
    stalled.before_delete("locks/", move || {
        let lease = other.b.vault.acquire_lease(org, "refresh", 90).unwrap();
        send.send(lease).unwrap();
    });
    first.release().unwrap();
    let second = taken.recv().unwrap();

    assert_eq!(
        world.a.vault.acquire_lease(org, "refresh", 90).unwrap_err(),
        Code::SecretLocked,
        "the new holder still holds it"
    );
    second.release().unwrap();
    assert!(world.a.vault.acquire_lease(org, "refresh", 90).is_ok());
}

/// Five old approval markers and one foreign name, swept one page of two per run: three runs,
/// each going on where the last stopped, and the foreign name counted, not fatal.
#[test]
fn the_sweep_reads_a_page_budget_per_run_and_skips_foreign_names() {
    let dir = tempfile::tempdir().unwrap();
    let limits = Limits {
        sweep_page_size: 2,
        sweep_pages: 1,
        ..Limits::default()
    };
    let world = World::with_limits(dir.path(), limits);
    let org = address(1, 0, 1).org;
    let now = world.clock.now();
    for n in 1..=5 {
        let nonce = format!("nonce-{n}");
        world
            .a
            .vault
            .consume_once(org, OnceKind::Approval, &nonce, now + 60)
            .unwrap();
    }
    // An object no vault wrote: a name with a space, where the fake keeps approval markers.
    let foreign = dir
        .path()
        .join(format!("objects/d_approvals/d_{org}/o_bad name"));
    std::fs::write(foreign, [0u8; 16]).unwrap();
    world.clock.advance(Limits::default().once_horizon_secs());

    let swept: Vec<u64> = (0..3)
        .map(|_| world.a.vault.sweep(None).unwrap().markers)
        .collect();
    assert_eq!(swept, [2, 2, 1]);
    assert_eq!(count(&world, "approvals/"), 0);
    let metrics = world.a.vault.metrics();
    assert_eq!((metrics.swept, metrics.sweep_foreign), (5, 1));
    // The prefix was read to its end: the next run starts over, and finds only the foreign name.
    assert_eq!(world.a.vault.sweep(None).unwrap().markers, 0);
    assert_eq!(world.a.vault.metrics().sweep_foreign, 2);
}
