//! Abandoning a candidate: it never activates afterwards, on any replica and in any order with
//! a concurrent `activate`, and a pointer never names a key the abandon deleted.
#![cfg(test)]

use std::sync::Arc;

use bma_keysvc::KeyService;
use bma_managed::testing::{Interposed, World, activation, address, item, plain};
use bma_managed::{Abandoned, Sealed};
use bma_resolve::ManagedKeys;
use bma_types::Code;
use bma_vault::managed::{DkId, ManagedAddress};

const VALUE: &[u8] = b"not-a-real-token-0001";
const NEXT: &[u8] = b"not-a-real-token-0002";

fn world() -> (tempfile::TempDir, Arc<World>) {
    let dir = tempfile::tempdir().unwrap();
    let world = Arc::new(World::open(dir.path()));
    (dir, world)
}

fn names(world: &World, prefix: &str) -> Vec<String> {
    let listed = world.a.keys.list(prefix).unwrap();
    listed.iter().map(|l| l.name.as_str().to_owned()).collect()
}

/// The pointer names a key that exists, or nothing: the property every order must keep.
fn pointer_names_a_live_key(world: &World, at: ManagedAddress) {
    if let Some(pointer) = world.a.vault.active(at.org, at.secret).unwrap() {
        let key = format!(
            "dk/{}/{}/{}/{}",
            at.org, at.secret, pointer.version, pointer.dk_id
        );
        assert!(names(world, "dk/").contains(&key), "{key} is gone");
    }
}

fn opens(world: &World, at: ManagedAddress, sealed: &Sealed) -> Result<(), Code> {
    world
        .b
        .vault
        .open_managed(&item(at, &sealed.envelope))
        .map(drop)
}

#[test]
fn an_abandoned_candidate_never_activates_and_the_pointer_does_not_move() {
    let (_dir, world) = world();
    let now = world.clock.now();
    let (v1, v2) = (address(1, 7, 1), address(1, 7, 2));
    let first = world.seal_active(&world.a, v1, &plain(VALUE, now));
    let second = world.seal(&world.a, v2, &plain(NEXT, now));
    let before = world.a.vault.active(v1.org, v1.secret).unwrap();
    for _ in 0..2 {
        let abandoned = world.b.vault.abandon(&v2, &second.dk_id).unwrap();
        assert_eq!(abandoned, Abandoned::Abandoned, "the same answer twice");
    }
    for replica in [&world.a, &world.b] {
        let refused = replica.vault.activate(&activation(v2, &second));
        assert_eq!(refused.unwrap_err(), Code::SecretVersionConflict);
    }
    assert_eq!(world.a.vault.active(v1.org, v1.secret).unwrap(), before);
    assert_eq!(
        opens(&world, v1, &first),
        Ok(()),
        "the active version still opens"
    );
    assert_eq!(names(&world, "dk/").len(), 1, "the candidate's key is gone");
    // A new candidate of the same version is not fenced by the old one's tombstone.
    let again = world.seal(&world.b, v2, &plain(NEXT, now));
    world.b.vault.activate(&activation(v2, &again)).unwrap();
    assert_eq!(opens(&world, v2, &again), Ok(()));
}

#[test]
fn abandon_of_the_active_candidate_answers_active_and_touches_nothing() {
    let (_dir, world) = world();
    let v1 = address(1, 7, 1);
    let sealed = world.seal_active(&world.a, v1, &plain(VALUE, world.clock.now()));
    for _ in 0..2 {
        let answer = world.b.vault.abandon(&v1, &sealed.dk_id).unwrap();
        assert_eq!(answer, Abandoned::Active);
    }
    assert_eq!(opens(&world, v1, &sealed), Ok(()));
    assert!(names(&world, "abandoned/").is_empty());
    pointer_names_a_live_key(&world, v1);
}

#[test]
fn a_dk_id_of_another_version_is_refused_and_nothing_changes() {
    let (_dir, world) = world();
    let now = world.clock.now();
    let (v1, v2, v3) = (address(1, 7, 1), address(1, 7, 2), address(1, 7, 3));
    let first = world.seal_active(&world.a, v1, &plain(VALUE, now));
    let second = world.seal(&world.a, v2, &plain(NEXT, now));
    let before = (names(&world, "dk/"), names(&world, "abandoned/"));
    // The pointer names it at version 1; its key object is under version 2.
    for (wrong, dk_id) in [(v2, first.dk_id), (v3, first.dk_id), (v3, second.dk_id)] {
        let refused = world.b.vault.abandon(&wrong, &dk_id);
        assert_eq!(refused.unwrap_err(), Code::SecretVersionConflict);
    }
    assert_eq!((names(&world, "dk/"), names(&world, "abandoned/")), before);
    world.a.vault.activate(&activation(v2, &second)).unwrap();
}

#[test]
fn a_first_candidate_is_abandoned_with_no_pointer_and_a_new_one_activates() {
    let (_dir, world) = world();
    let now = world.clock.now();
    let v1 = address(1, 7, 1);
    let lost = world.seal(&world.a, v1, &plain(VALUE, now));
    assert_eq!(
        world.a.vault.abandon(&v1, &lost.dk_id).unwrap(),
        Abandoned::Abandoned
    );
    // "Nothing active yet" reads as no pointer, and opens nothing.
    assert_eq!(world.b.vault.active(v1.org, v1.secret).unwrap(), None);
    assert_eq!(opens(&world, v1, &lost), Err(Code::SecretRevoked));
    let refused = world.b.vault.activate(&activation(v1, &lost));
    assert_eq!(refused.unwrap_err(), Code::SecretVersionConflict);
    let fresh = world.seal(&world.b, v1, &plain(NEXT, now));
    world.b.vault.activate(&activation(v1, &fresh)).unwrap();
    assert_eq!(opens(&world, v1, &fresh), Ok(()));
    assert_eq!(opens(&world, v1, &lost), Err(Code::SecretRevoked));
    // A candidate never sealed is fenced too, and answers the same.
    let unknown = DkId([9; 16]);
    let v2 = address(1, 7, 2);
    assert_eq!(
        world.a.vault.abandon(&v2, &unknown).unwrap(),
        Abandoned::Abandoned
    );
    // Destroying a secret that only ever had "nothing active" leaves a plain tombstone.
    let other = address(1, 8, 1);
    world.a.vault.abandon(&other, &unknown).unwrap();
    assert_eq!(world.a.vault.destroy(other.org, other.secret), Ok(false));
    let sealed_after = world.a.vault.active(other.org, other.secret).unwrap();
    assert!(sealed_after.is_some(), "destroyed for good");
}

/// Both orders of the race, for a first version (no pointer yet) and a later one.
#[test]
fn abandon_racing_activate_never_leaves_a_pointer_naming_a_deleted_key() {
    for first_version in [true, false] {
        // The abandon's generation move lands between the activation's read and its swap.
        let (_dir, world) = world();
        let now = world.clock.now();
        let at = prepare(&world, first_version);
        let sealed = world.seal(&world.a, at, &plain(NEXT, now));
        let stalled = Interposed::over(world.b.keys.clone());
        let slow = world.vault_over(stalled.clone());
        let (fast, dk_id) = (world.clone(), sealed.dk_id);
        stalled.before_put("active/", move || {
            let abandoned = fast.a.vault.abandon(&at, &dk_id).unwrap();
            assert_eq!(abandoned, Abandoned::Abandoned);
        });
        let refused = slow.activate(&activation(at, &sealed));
        assert_eq!(refused.unwrap_err(), Code::SecretVersionConflict);
        assert_eq!(opens(&world, at, &sealed), Err(Code::SecretRevoked));
        pointer_names_a_live_key(&world, at);

        // The activation's swap lands between the abandon's read and its tombstone.
        let (_dir, world) = world_again();
        let now = world.clock.now();
        let at = prepare(&world, first_version);
        let sealed = world.seal(&world.a, at, &plain(NEXT, now));
        let stalled = Interposed::over(world.b.keys.clone());
        let slow = world.vault_over(stalled.clone());
        let (fast, winner) = (world.clone(), sealed.clone());
        stalled.before_put("abandoned/", move || {
            fast.a.vault.activate(&activation(at, &winner)).unwrap();
        });
        assert_eq!(slow.abandon(&at, &sealed.dk_id).unwrap(), Abandoned::Active);
        assert_eq!(opens(&world, at, &sealed), Ok(()), "the key is intact");
        assert!(names(&world, "abandoned/").is_empty(), "no tombstone left");
        pointer_names_a_live_key(&world, at);

        // The activation starts after the tombstone and before the generation move: refused.
        let (_dir, world) = world_again();
        let now = world.clock.now();
        let at = prepare(&world, first_version);
        let sealed = world.seal(&world.a, at, &plain(NEXT, now));
        let stalled = Interposed::over(world.b.keys.clone());
        let slow = world.vault_over(stalled.clone());
        let (fast, loser) = (world.clone(), sealed.clone());
        stalled.before_put("active/", move || {
            let refused = fast.a.vault.activate(&activation(at, &loser));
            assert_eq!(refused.unwrap_err(), Code::SecretVersionConflict);
        });
        assert_eq!(
            slow.abandon(&at, &sealed.dk_id).unwrap(),
            Abandoned::Abandoned
        );
        assert_eq!(opens(&world, at, &sealed), Err(Code::SecretRevoked));
        pointer_names_a_live_key(&world, at);
    }
}

fn world_again() -> (tempfile::TempDir, Arc<World>) {
    world()
}

/// The address of the candidate under test: version 1 of a new secret, or version 2 over an
/// active version 1.
fn prepare(world: &World, first_version: bool) -> ManagedAddress {
    if first_version {
        return address(1, 7, 1);
    }
    world.seal_active(&world.a, address(1, 7, 1), &plain(VALUE, world.clock.now()));
    address(1, 7, 2)
}

#[test]
fn tombstones_are_swept_once_the_pointer_passed_them_or_after_a_day() {
    let (_dir, world) = world();
    let now = world.clock.now();
    let (v1, v2) = (address(1, 7, 1), address(1, 7, 2));
    let lost = world.seal(&world.a, v1, &plain(VALUE, now));
    world.a.vault.abandon(&v1, &lost.dk_id).unwrap();
    world.a.vault.sweep(None).unwrap();
    assert_eq!(
        names(&world, "abandoned/").len(),
        1,
        "still fencing version 1"
    );
    let fresh = world.seal_active(&world.a, v1, &plain(VALUE, now));
    world.a.vault.sweep(None).unwrap();
    assert!(
        names(&world, "abandoned/").is_empty(),
        "version 1 is settled"
    );
    assert_eq!(opens(&world, v1, &fresh), Ok(()));
    // One the pointer never reaches goes after a day.
    world.a.vault.abandon(&v2, &DkId([7; 16])).unwrap();
    world.clock.advance(86_400);
    world.a.vault.sweep(None).unwrap();
    assert!(names(&world, "abandoned/").is_empty());
}
