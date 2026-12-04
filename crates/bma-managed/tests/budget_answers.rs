//! What a budgeted call answers (review round 3, A5 and A10): a destroy says so when a key
//! object outlived it, and a rotation stopped at its deadline stops listing too.
#![cfg(test)]

use bma_keysvc::{KeyService, ObjectName, Precondition};
use bma_managed::testing::{Interposed, World, address, plain};

const VALUE: &[u8] = b"not-a-real-token-0001";

fn count(world: &World, prefix: &str) -> usize {
    world.a.keys.list(prefix).unwrap().len()
}

/// A data key object written between the destroy's listing and its delete (an org key rotation
/// re-wrapped it) keeps its new generation, so the conditional delete loses. The destroy used to
/// answer that every delete was done while the object was still there.
#[test]
fn a_destroy_that_lost_a_delete_says_it_is_not_done() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let at = address(1, 7, 1);
    world.seal_active(&world.a, at, &plain(VALUE, world.clock.now()));
    let listed = world.a.keys.list("dk/").unwrap();
    assert_eq!(listed.len(), 1);

    let raced = Interposed::over(world.a.keys.clone());
    let destroyer = world.vault_over(raced.clone());
    let (keys, name, was) = (
        world.a.keys.clone(),
        listed[0].name.clone(),
        listed[0].generation,
    );
    raced.before_delete("dk/", move || {
        let object = keys.get(&name).unwrap().unwrap();
        keys.put(&name, &object.bytes, Precondition::Matches(was))
            .unwrap();
    });
    let (was_active, done) = destroyer
        .destroy_while(at.org, at.secret, &|| true)
        .unwrap();
    assert!(was_active);
    assert_eq!(count(&world, "dk/"), 1, "the rewritten object was deleted");
    assert!(!done, "a key object is left and the answer says done");
    // The same call again finishes it.
    let again = destroyer
        .destroy_while(at.org, at.secret, &|| true)
        .unwrap();
    assert_eq!(again, (false, true));
    assert_eq!(count(&world, "dk/"), 0);
}

/// A rotation whose deadline has passed used to skip every remaining data key and still list
/// every page of the org's keys to the end.
#[test]
fn a_rotation_past_its_deadline_lists_no_further_page() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let at = address(1, 7, 1);
    world.seal_active(&world.a, at, &plain(VALUE, world.clock.now()));
    // Three pages of names under the org's data keys.
    for n in 0..2100 {
        let name = ObjectName::new(&format!("dk/{}/filler/{n:05}", at.org)).unwrap();
        world
            .a
            .keys
            .put(&name, b"x", Precondition::CreateOnly)
            .unwrap();
    }
    let counted = Interposed::over(world.a.keys.clone());
    let rotator = world.vault_over(counted.clone());
    let report = rotator.rotate_org_while(at.org, &|| false).unwrap();
    assert!(!report.complete);
    assert_eq!(report.rewrapped, 0);
    assert_eq!(counted.lists(), 1, "pages listed after the deadline");
    // With time, the same rotation goes on to the end.
    let report = rotator.rotate_org_while(at.org, &|| true).unwrap();
    assert!(report.complete);
    assert_eq!(report.rewrapped, 1);
}
