//! Markers and clocks: a spent nonce is forgotten by the `exp` it stores, on the sweeper's clock,
//! the margin later. Never by the store's `created_at`, which no replica judged the nonce by.
#![cfg(test)]

use std::path::Path;
use std::sync::Arc;

use bma_keysvc::KeyService;
use bma_keysvc::fake::FakeKeyService;
use bma_managed::testing::{KEY_ID, TestClock, World, address};
use bma_managed::{EntryKeys, Limits, ManagedVault, OnceKind};
use bma_types::Code;
use bma_vault::OsRandom;

/// A replica over the world's store whose clock runs `ahead` seconds fast. With `store_too` the
/// store dates its writes by that clock as well, else by the world's.
fn fast_replica(
    world: &World,
    dir: &Path,
    ahead: u64,
    store_too: bool,
) -> (ManagedVault, TestClock) {
    let clock = TestClock::at(world.clock.now() + ahead);
    let dated = if store_too { &clock } else { &world.clock };
    let keys = Arc::new(FakeKeyService::open(dir, dated.clock()).unwrap());
    let entry = EntryKeys {
        key_ids: vec![KEY_ID.to_owned()],
        root_public: world.root.public_key(),
    };
    let limits = Limits::default();
    let vault = ManagedVault::new(keys, clock.clock(), Box::new(OsRandom), entry, limits).unwrap();
    (vault, clock)
}

/// Replica A spends a proof that expires in a day, the most `consume_once` takes. Replica B's
/// clock is 200 s fast. When B's clock passes `exp`, A still takes the proof as valid: a sweep
/// by B that deleted the marker then (it is a day old by the store's date) let the same proof
/// be spent a second time on A.
#[test]
fn a_fast_replicas_sweep_does_not_reopen_a_nonce_another_replica_still_takes() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let (fast, fast_clock) = fast_replica(&world, dir.path(), 200, true);
    let org = address(1, 0, 1).org;
    let limits = Limits::default();
    let exp = world.clock.now() + limits.once_max_ttl_secs;
    let spend = || {
        world
            .a
            .vault
            .consume_once(org, OnceKind::Approval, "nonce-1", exp)
    };
    let markers = || world.a.keys.list("approvals/").unwrap().len();
    spend().unwrap();

    let both = |secs: u64| {
        world.clock.advance(secs);
        fast_clock.advance(secs);
    };
    // B's clock: `exp + 100`. A's: `exp - 100`, where the proof is still good.
    both(limits.once_max_ttl_secs - 100);
    assert_eq!(fast.sweep(None).unwrap().markers, 0);
    assert_eq!(markers(), 1);
    assert_eq!(
        spend().unwrap_err(),
        Code::HelperApprovalRefused,
        "replayed"
    );

    // B's clock one second short of `exp + margin`: kept. At it: forgotten, and by then A's
    // clock is past `exp`, so A refuses the proof as expired.
    both(limits.clock_margin_secs - 101);
    assert_eq!(fast.sweep(None).unwrap().markers, 0);
    both(1);
    assert_eq!(fast.sweep(None).unwrap().markers, 1);
    assert_eq!(markers(), 0);
    assert!(world.clock.now() >= exp);
    assert_eq!(spend().unwrap_err(), Code::HelperApprovalRefused, "expired");
}

/// The marker's date in the store says nothing about its nonce: a replica whose clock is 1000 s
/// fast spends a proof that, by its clock, expires in a day. By the store's date the marker is
/// a day and the margin old 700 s before the proof expires on a correct clock. A sweep that went
/// by that date forgot the nonce, and a correct replica took the proof again.
#[test]
fn a_marker_is_deleted_by_the_exp_it_stores_not_by_its_date_in_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let (fast, _) = fast_replica(&world, dir.path(), 1000, false);
    let org = address(1, 0, 1).org;
    let limits = Limits::default();
    let exp = world.clock.now() + 1000 + limits.once_max_ttl_secs;
    fast.consume_once(org, OnceKind::Approval, "nonce-1", exp)
        .unwrap();
    let again = || {
        world
            .a
            .vault
            .consume_once(org, OnceKind::Approval, "nonce-1", exp)
    };

    // The store's date plus a day and the margin: the marker is read now, and kept.
    world.clock.advance(limits.once_horizon_secs());
    assert!(world.clock.now() < exp);
    assert_eq!(world.a.vault.sweep(None).unwrap().markers, 0);
    assert_eq!(
        again().unwrap_err(),
        Code::HelperApprovalRefused,
        "replayed"
    );
    world.clock.advance(1000 - 1);
    assert_eq!(world.a.vault.sweep(None).unwrap().markers, 0);
    world.clock.advance(1);
    assert_eq!(world.a.vault.sweep(None).unwrap().markers, 1);
    assert_eq!(again().unwrap_err(), Code::HelperApprovalRefused, "expired");
}

/// A marker whose content is not a number this crate wrote is left alone and counted.
#[test]
fn a_marker_this_crate_did_not_write_is_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let org = address(1, 0, 1).org;
    let name = bma_keysvc::ObjectName::new(&format!("approvals/{org}/planted")).unwrap();
    world
        .a
        .keys
        .put(&name, b"not a number", bma_keysvc::Precondition::CreateOnly)
        .unwrap();
    world.clock.advance(Limits::default().once_horizon_secs());
    assert_eq!(world.a.vault.sweep(None).unwrap().markers, 0);
    assert_eq!(world.a.keys.list("approvals/").unwrap().len(), 1);
    assert_eq!(world.a.vault.metrics().sweep_foreign, 1);
}
