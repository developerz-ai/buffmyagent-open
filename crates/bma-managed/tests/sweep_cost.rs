//! What a sweep costs and who runs it: `active/` is listed once per run and a pointer is read
//! only when it moved, one replica sweeps per turn, and a lease nobody released is swept.
#![cfg(test)]

use bma_keysvc::KeyService;
use bma_keysvc::fake::Op;
use bma_managed::Limits;
use bma_managed::testing::{World, address, plain};

const VALUE: &[u8] = b"not-a-real-token-0001";

fn pointer_gets(world: &World) -> u64 {
    (7..10)
        .map(|secret| {
            let at = address(1, secret, 1);
            let name = format!("active/{}/{}", at.org, at.secret);
            world.b.keys.count(Op::Get, &name)
        })
        .sum()
}

/// Every active data key is older than 10 minutes. Judging each by a read of its pointer was one
/// read per secret per run, on every replica.
#[test]
fn a_run_reads_a_pointer_only_when_its_listed_generation_is_new_to_the_replica() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let now = world.clock.now();
    for secret in 7..10 {
        world.seal_active(&world.a, address(1, secret, 1), &plain(VALUE, now));
    }
    world.clock.advance(Limits::default().candidate_ttl_secs);

    world.b.vault.sweep(None).unwrap();
    assert_eq!(world.b.vault.metrics().sweep_pointer_reads, 3);
    assert_eq!(pointer_gets(&world), 3);
    // Nothing moved: the next runs list `active/` and read no pointer.
    for _ in 0..3 {
        assert_eq!(world.b.vault.sweep(None).unwrap().data_keys, 0);
    }
    assert_eq!(world.b.vault.metrics().sweep_pointer_reads, 3);
    assert_eq!(pointer_gets(&world), 3);

    // One secret moves on: its pointer is read once more, and the others still are not.
    world.seal_active(&world.a, address(1, 8, 2), &plain(VALUE, world.clock.now()));
    world.clock.advance(Limits::default().candidate_ttl_secs);
    for _ in 0..2 {
        assert_eq!(world.b.vault.sweep(None).unwrap().data_keys, 0);
    }
    assert_eq!(world.b.vault.metrics().sweep_pointer_reads, 4);
    assert_eq!(world.a.keys.list("dk/").unwrap().len(), 3);
}

/// Every replica ticks once a minute. Only the one that takes the lease sweeps, and the lease is
/// kept to its expiry, so the store is swept once per turn however many replicas there are.
#[test]
fn one_replica_sweeps_per_turn() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    assert!(world.a.vault.sweep_in_turn(60).unwrap().is_some());
    assert_eq!(world.b.vault.sweep_in_turn(60).unwrap(), None);
    assert_eq!(world.a.vault.sweep_in_turn(60).unwrap(), None);
    world.clock.advance(59);
    assert_eq!(world.b.vault.sweep_in_turn(60).unwrap(), None);
    world.clock.advance(1);
    assert!(world.b.vault.sweep_in_turn(60).unwrap().is_some());
    assert_eq!(world.a.vault.sweep_in_turn(60).unwrap(), None);
    // The sweep's own lease is never what a sweep deletes.
    assert_eq!(world.a.keys.list("locks/").unwrap().len(), 1);
}

/// A holder that crashed leaves its lease object for ever: `locks/` was never swept.
#[test]
fn a_lease_nobody_released_is_swept_after_its_expiry_and_the_margin() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let org = address(1, 0, 1).org;
    let crashed = world.a.vault.acquire_lease(org, "refresh", 90).unwrap();
    std::mem::forget(crashed);
    let locks = || world.a.keys.list("locks/").unwrap().len();

    world
        .clock
        .advance(90 + Limits::default().clock_margin_secs - 1);
    assert_eq!(world.b.vault.sweep(None).unwrap().markers, 0);
    assert_eq!(locks(), 1);
    // A lease taken over meanwhile is a live one: it stays.
    let held = world.b.vault.acquire_lease(org, "refresh", 90).unwrap();
    world.clock.advance(1);
    assert_eq!(world.b.vault.sweep(None).unwrap().markers, 0);
    std::mem::forget(held);
    world
        .clock
        .advance(90 + Limits::default().clock_margin_secs);
    assert_eq!(world.b.vault.sweep(Some(org)).unwrap().markers, 1);
    assert_eq!(locks(), 0);
}
