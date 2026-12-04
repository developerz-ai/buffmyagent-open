//! The two budgets of an org deletion (`vault/destroy.rs`, `destroy_org`), the function the
//! route runs, with the route's clock supplied by the test: tombstoning has the first 12
//! seconds of a call, and deleting key objects 8 seconds counted from its own first delete.
//! Review round 3 (B5): no test asked either budget.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bma_keysvc::KeyService;
use bma_managed::testing::{Interposed, World, address, plain};
use bma_sidecar::vault::destroy::{BUDGET, DELETE_BUDGET, Destroyed, destroy_org};
use bma_types::OrgId;

const VALUE: &[u8] = b"not-a-real-token-0001";

/// Three active secrets in org `n`.
fn org(world: &World, n: u128) -> OrgId {
    for secret in 7..10 {
        let at = address(n, secret, 1);
        world.seal_active(&world.a, at, &plain(VALUE, world.clock.now()));
    }
    address(n, 0, 1).org
}

fn count(world: &World, prefix: &str) -> usize {
    world.a.keys.list(prefix).unwrap().len()
}

/// A destroy of `org` whose clock reads `start` until its first key object is about to be
/// deleted, and `at_delete` from then on.
fn destroy(world: &World, org: OrgId, start: Duration, at_delete: Duration) -> Destroyed {
    let clock = Arc::new(AtomicU64::new(start.as_millis() as u64));
    let slow = Interposed::over(world.a.keys.clone());
    let vault = world.vault_over(slow.clone());
    let later = clock.clone();
    slow.before_delete(&format!("dk/{org}/"), move || {
        later.store(at_delete.as_millis() as u64, Ordering::SeqCst);
    });
    let elapsed = || Duration::from_millis(clock.load(Ordering::SeqCst));
    destroy_org(&vault, org, None, &elapsed).unwrap()
}

#[test]
fn tombstoning_stops_when_the_time_left_is_the_deletes_own() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let org = org(&world, 1);
    let tombstone_budget = BUDGET - DELETE_BUDGET;
    assert_eq!(tombstone_budget, Duration::from_secs(12));
    let late = destroy(&world, org, tombstone_budget, tombstone_budget);
    let nothing = Destroyed {
        destroyed: 0,
        processed: 0,
        complete: false,
        next: Some(String::new()),
    };
    assert_eq!(late, nothing);
    assert_eq!(count(&world, &format!("dk/{org}/")), 3);
}

#[test]
fn the_deletes_have_eight_seconds_from_their_first_and_no_more() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let secs = Duration::from_millis;
    // Tombstoned by second 11; the first delete took until 18.9: under 8 seconds of deleting,
    // so the call goes on to the end, long after the tombstoning's own time was up.
    let org_a = org(&world, 1);
    let done = destroy(&world, org_a, secs(11_000), secs(18_900));
    assert_eq!((done.destroyed, done.complete, done.next), (3, true, None));
    assert_eq!(count(&world, &format!("dk/{org_a}/")), 0);
    assert_eq!(count(&world, &format!("orgkeys/{org_a}")), 0);

    // The first delete took until 19.5: over 8 seconds of deleting, inside the 20 of the call.
    // It stops, the org's key stays, and the answer says to call again.
    let org_b = org(&world, 2);
    let cut = destroy(&world, org_b, secs(11_000), secs(19_500));
    assert_eq!((cut.destroyed, cut.complete), (3, false));
    assert_eq!(cut.next.as_deref(), Some(""));
    assert_eq!(count(&world, &format!("orgkeys/{org_b}")), 1);
    assert!(count(&world, &format!("dk/{org_b}/")) > 0);
    let again = destroy(&world, org_b, secs(0), secs(0));
    assert_eq!((again.destroyed, again.complete), (0, true));
    assert_eq!(count(&world, &format!("orgkeys/{org_b}")), 0);
}
