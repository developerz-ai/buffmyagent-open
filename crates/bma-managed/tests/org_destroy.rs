//! Org deletion in two phases: tombstoning that a cursor may resume, and deletes that never rest
//! on the cursor (review round 2, A6 and B3).
#![cfg(test)]

use bma_keysvc::KeyService;
use bma_managed::OrgBudget;
use bma_managed::testing::{World, address, plain};
use bma_vault::managed::PointerState;

const VALUE: &[u8] = b"not-a-real-token-0001";

fn count(world: &World, prefix: &str) -> usize {
    world.a.keys.list(prefix).unwrap().len()
}

/// An org deletion is gone through a page at a time and can stop between pages: the caller gets
/// what was done and where to go on, and the org's key stays until the last page is done.
#[test]
fn an_org_deletion_stops_at_its_deadline_and_goes_on_from_where_it_stopped() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let now = world.clock.now();
    let org = address(1, 0, 1).org;
    for secret in 0..101 {
        world.seal_active(&world.a, address(1, secret, 1), &plain(VALUE, now));
    }
    // Out of time before the first page: nothing is done, and the answer says to start over.
    let none = world
        .a
        .vault
        .destroy_org(org, None, OrgBudget::same(&|| false))
        .unwrap();
    assert_eq!((none.destroyed, none.next.as_deref()), (0, Some("")));

    let asked = std::cell::Cell::new(0);
    let one_page = || asked.replace(asked.get() + 1) == 0;
    let first = world
        .a
        .vault
        .destroy_org(org, None, OrgBudget::same(&one_page))
        .unwrap();
    assert_eq!((first.destroyed, first.secrets), (100, 100));
    let next = first.next.expect("a second page is left");
    assert_eq!(count(&world, &format!("orgkeys/{org}")), 1);
    assert_eq!(count(&world, "dk/"), 101, "keys go when the org is done");

    let rest = world
        .b
        .vault
        .destroy_org(org, Some(&next), OrgBudget::same(&|| true))
        .unwrap();
    // The last page, then the whole org once more from the start: the cursor is the caller's
    // string, so this replica reads each pointer itself before it deletes the org's key.
    assert_eq!((rest.destroyed, rest.secrets, rest.next), (1, 101, None));
    assert_eq!((count(&world, "dk/"), count(&world, "orgkeys/")), (0, 0));
    assert_eq!(world.a.vault.metrics().destroys, 100);
}

/// Review round 2 (A6, B3): the delete phase never rests on the cursor. A cursor past the end
/// skips nothing, and a secret activated behind a pass is tombstoned before the org's key goes.
#[test]
fn an_org_key_is_never_deleted_while_a_pointer_of_the_org_is_active() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let now = world.clock.now();
    let org = address(1, 0, 1).org;
    for secret in 0..3 {
        world.seal_active(&world.a, address(1, secret, 1), &plain(VALUE, now));
    }
    let active = |secret: u128| {
        let pointer = world.b.vault.active(org, address(1, secret, 1).secret);
        pointer.unwrap().map(|pointer| pointer.state)
    };
    // A page token the app made up, past every name.
    let forged = world
        .a
        .vault
        .destroy_org(org, Some("\u{10ffff}"), OrgBudget::same(&|| true))
        .unwrap();
    assert_eq!((forged.destroyed, forged.next), (3, None));
    for secret in 0..3 {
        assert_eq!(active(secret), Some(PointerState::Destroyed));
    }
    assert_eq!(count(&world, "orgkeys/"), 0);

    // Another org: the tombstone budget ends after its only page, before the walk from the
    // start that has to follow a pass that found something alive. Its key stays.
    let org = address(2, 0, 1).org;
    world.seal_active(&world.a, address(2, 0, 1), &plain(VALUE, now));
    let asked = std::cell::Cell::new(0);
    let one_page = || asked.replace(asked.get() + 1) == 0;
    let stopped = world
        .a
        .vault
        .destroy_org(org, None, OrgBudget::same(&one_page))
        .unwrap();
    assert_eq!((stopped.destroyed, stopped.next.as_deref()), (1, Some("")));
    assert_eq!(count(&world, &format!("orgkeys/{org}")), 1);
    // A secret activated meanwhile is found by the next call before anything is deleted.
    world.seal_active(&world.b, address(2, 1, 1), &plain(VALUE, now));
    let done = world
        .a
        .vault
        .destroy_org(org, stopped.next.as_deref(), OrgBudget::same(&|| true))
        .unwrap();
    assert_eq!((done.destroyed, done.next), (1, None));
    let late = world.b.vault.active(org, address(2, 1, 1).secret).unwrap();
    assert_eq!(late.map(|p| p.state), Some(PointerState::Destroyed));
    assert_eq!(count(&world, &format!("orgkeys/{org}")), 0);
}

/// The delete phase has its own budget: when it ends, the org's key is still there, and the next
/// call goes on.
#[test]
fn an_org_deletion_out_of_delete_budget_keeps_the_org_key_for_the_next_call() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let now = world.clock.now();
    let org = address(1, 0, 1).org;
    for secret in 0..5 {
        world.seal_active(&world.a, address(1, secret, 1), &plain(VALUE, now));
    }
    let deletes = std::cell::Cell::new(0);
    let two = || deletes.replace(deletes.get() + 1) < 2;
    let budget = OrgBudget {
        tombstone: &|| true,
        delete: &two,
    };
    let stopped = world.a.vault.destroy_org(org, None, budget).unwrap();
    assert_eq!((stopped.destroyed, stopped.next.as_deref()), (5, Some("")));
    assert_eq!((count(&world, "dk/"), count(&world, "orgkeys/")), (3, 1));
    let done = world
        .a
        .vault
        .destroy_org(org, Some(""), OrgBudget::same(&|| true))
        .unwrap();
    assert_eq!((done.destroyed, done.secrets, done.next), (0, 0, None));
    assert_eq!((count(&world, "dk/"), count(&world, "orgkeys/")), (0, 0));
}
