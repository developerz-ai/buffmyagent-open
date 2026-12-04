//! An activation whose swap only lost to writes that changed nothing (review round 2, A5).
#![cfg(test)]

use std::sync::Arc;

use bma_managed::ActivateRequest;
use bma_managed::testing::{Interposed, World, activation, address, plain};
use bma_types::Code;
use bma_vault::managed::{DkId, ManagedAddress};

const VALUE: &[u8] = b"not-a-real-token-0001";
const NEXT: &[u8] = b"not-a-real-token-0002";

/// An `abandon` of some other candidate of the version, right before each swap of the activation
/// under test: the pointer's generation moves and its content does not.
fn abandon_before_each_swap(
    stalled: &Arc<Interposed>,
    world: &Arc<World>,
    at: ManagedAddress,
    left: u8,
) {
    if left == 0 {
        return;
    }
    let (again, other) = (stalled.clone(), world.clone());
    stalled.before_put("active/", move || {
        other.b.vault.abandon(&at, &DkId([left; 16])).unwrap();
        abandon_before_each_swap(&again, &other, at, left - 1);
    });
}

/// Review round 2 (A5): losing every swap to writes that changed nothing is not "another
/// candidate won". The caller keeps its candidate and asks again; a token set just obtained is
/// not thrown away.
#[test]
fn an_activation_that_only_lost_to_fences_is_unavailable_not_a_conflict() {
    let dir = tempfile::tempdir().unwrap();
    let world = Arc::new(World::open(dir.path()));
    let now = world.clock.now();
    let (v1, v2) = (address(1, 7, 1), address(1, 7, 2));
    world.seal_active(&world.a, v1, &plain(VALUE, now));
    let candidate = world.seal(&world.a, v2, &plain(NEXT, now));
    let stalled = Interposed::over(world.a.keys.clone());
    let slow = world.vault_over(stalled.clone());
    abandon_before_each_swap(&stalled, &world, v2, 4);
    assert_eq!(
        slow.activate(&activation(v2, &candidate)).unwrap_err(),
        Code::SecretSourceUnavailable
    );
    // Nobody won: the pointer is where it was, and the same call again activates.
    assert_eq!(
        world
            .b
            .vault
            .active(v1.org, v1.secret)
            .unwrap()
            .unwrap()
            .version,
        1
    );
    assert_eq!(
        slow.activate(&activation(v2, &candidate)).unwrap().version,
        2
    );
    // A candidate that did lose is still told so.
    let late = world.seal(&world.a, address(1, 7, 3), &plain(VALUE, now));
    let loser = ActivateRequest {
        address: v2,
        ..activation(v2, &late)
    };
    assert!(slow.activate(&loser).is_err());
    let third = world.seal(&world.a, address(1, 7, 3), &plain(NEXT, now));
    world
        .b
        .vault
        .activate(&activation(address(1, 7, 3), &late))
        .unwrap();
    assert_eq!(
        slow.activate(&activation(address(1, 7, 3), &third))
            .unwrap_err(),
        Code::SecretVersionConflict
    );
}
