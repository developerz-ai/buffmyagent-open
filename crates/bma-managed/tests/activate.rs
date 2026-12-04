//! Activation and retirement: one version forward at a time, one winner, the same answer twice,
//! and the old envelope dead on every replica.
#![cfg(test)]

use bma_keysvc::KeyService;
use bma_keysvc::fake::Op;
use bma_managed::ActivateRequest;
use bma_managed::testing::{World, activation, address, item, plain};
use bma_resolve::ManagedKeys;
use bma_types::Code;

const VALUE: &[u8] = b"not-a-real-token-0001";
const NEXT: &[u8] = b"not-a-real-token-0002";

fn key_objects(world: &World) -> Vec<String> {
    let listed = world.a.keys.list("dk/").unwrap();
    listed.iter().map(|l| l.name.as_str().to_owned()).collect()
}

#[test]
fn the_version_must_be_the_pointers_plus_one() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let now = world.clock.now();
    let v1 = address(1, 7, 1);
    let first = world.seal(&world.a, v1, &plain(VALUE, now));
    // `expected` must be the version before: none for a first activation.
    let wrong = ActivateRequest {
        expected: Some(1),
        ..activation(v1, &first)
    };
    assert_eq!(
        world.a.vault.activate(&wrong).unwrap_err(),
        Code::SecretVersionConflict
    );
    world.a.vault.activate(&activation(v1, &first)).unwrap();

    let v2 = address(1, 7, 2);
    let second = world.seal(&world.a, v2, &plain(NEXT, now));
    world.a.vault.activate(&activation(v2, &second)).unwrap();
    // Version 1 again, and a jump to version 4: the pointer does neither.
    assert_eq!(
        world.b.vault.activate(&activation(v1, &first)).unwrap_err(),
        Code::SecretVersionConflict
    );
    let mut jump = activation(address(1, 7, 4), &second);
    jump.expected = Some(3);
    // The envelope says version 2: it is not version 4's.
    assert_eq!(
        world.b.vault.activate(&jump).unwrap_err(),
        Code::SecretDecryptFailed
    );
    assert_eq!(
        world
            .a
            .vault
            .active(v1.org, v1.secret)
            .unwrap()
            .unwrap()
            .version,
        2
    );
}

#[test]
fn an_envelope_must_authenticate_under_the_candidate_in_the_key_store() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let now = world.clock.now();
    let at = address(1, 7, 1);
    let one = world.seal(&world.a, at, &plain(VALUE, now));
    let two = world.seal(&world.a, at, &plain(NEXT, now));
    // One candidate's envelope under the other candidate's key id.
    let mut crossed = activation(at, &one);
    crossed.dk_id = two.dk_id;
    assert_eq!(
        world.a.vault.activate(&crossed).unwrap_err(),
        Code::SecretDecryptFailed
    );
    let mut spliced = one.envelope.clone();
    spliced[6..22].copy_from_slice(&two.dk_id.0);
    let forged = ActivateRequest {
        dk_id: two.dk_id,
        envelope: &spliced,
        ..activation(at, &one)
    };
    assert_eq!(
        world.a.vault.activate(&forged).unwrap_err(),
        Code::SecretDecryptFailed
    );
    // A key id no sidecar wrote.
    let mut unknown = one.envelope.clone();
    unknown[6..22].copy_from_slice(&[0x55; 16]);
    let missing = ActivateRequest {
        dk_id: bma_vault::managed::DkId([0x55; 16]),
        envelope: &unknown,
        ..activation(at, &one)
    };
    assert_eq!(
        world.a.vault.activate(&missing).unwrap_err(),
        Code::SecretDecryptFailed
    );
    assert_eq!(world.a.vault.active(at.org, at.secret).unwrap(), None);
}

#[test]
fn activate_twice_answers_the_same_and_repairs_a_crash_between_swap_and_delete() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let now = world.clock.now();
    let v1 = address(1, 7, 1);
    world.seal_active(&world.a, v1, &plain(VALUE, now));
    let v2 = address(1, 7, 2);
    let second = world.seal(&world.a, v2, &plain(NEXT, now));
    let loser = world.seal(&world.a, v2, &plain(NEXT, now));
    assert_eq!(key_objects(&world).len(), 3);

    // The key service dies right after the pointer swap: the deletes of step d do not happen.
    world.a.keys.reset_counts();
    let puts_before = world.a.keys.count(Op::Put, "active/");
    assert_eq!(puts_before, 0);
    // Calls of activate up to and including the swap: pointer read, the abandon tombstone's
    // read, candidate read, org key check, the swap. Then everything fails.
    world.a.keys.fail_after(5);
    assert_eq!(
        world
            .a
            .vault
            .activate(&activation(v2, &second))
            .unwrap_err(),
        Code::SecretSourceUnavailable
    );
    assert_eq!(world.a.keys.count(Op::Put, "active/"), 1);
    world.a.keys.heal();
    assert_eq!(key_objects(&world).len(), 3, "nothing was retired yet");
    assert_eq!(
        world
            .b
            .vault
            .active(v2.org, v2.secret)
            .unwrap()
            .unwrap()
            .version,
        2
    );

    // The retry, here on the other replica, answers as the first call would have and deletes.
    let again = world.b.vault.activate(&activation(v2, &second)).unwrap();
    assert_eq!(again.dk_id, second.dk_id.to_hex());
    let left = key_objects(&world);
    assert_eq!(left.len(), 1);
    assert!(left[0].ends_with(&second.dk_id.to_hex()));
    assert_eq!(
        world.a.vault.activate(&activation(v2, &second)).unwrap(),
        again
    );
    // The losing candidate of the same version cannot be activated after the fact.
    assert_eq!(
        world.a.vault.activate(&activation(v2, &loser)).unwrap_err(),
        Code::SecretVersionConflict
    );
}

#[test]
fn two_replicas_activating_two_candidates_of_one_version_have_one_winner() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let now = world.clock.now();
    let v1 = address(1, 7, 1);
    let first = world.seal_active(&world.a, v1, &plain(VALUE, now));
    let v2 = address(1, 7, 2);
    let from_a = world.seal(&world.a, v2, &plain(NEXT, now));
    let from_b = world.seal(&world.b, v2, &plain(NEXT, now));

    let (won_a, won_b) = std::thread::scope(|scope| {
        let a = scope.spawn(|| world.a.vault.activate(&activation(v2, &from_a)));
        let b = scope.spawn(|| world.b.vault.activate(&activation(v2, &from_b)));
        (a.join().unwrap(), b.join().unwrap())
    });
    let (winner, loser) = match (&won_a, &won_b) {
        (Ok(_), Err(Code::SecretVersionConflict)) => (&from_a, &from_b),
        (Err(Code::SecretVersionConflict), Ok(_)) => (&from_b, &from_a),
        other => panic!("exactly one activation wins: {other:?}"),
    };
    // The winner's retry repeats the deletes whichever call ran last.
    world.a.vault.activate(&activation(v2, winner)).unwrap();
    let left = key_objects(&world);
    assert_eq!(left.len(), 1, "{left:?}");
    assert!(left[0].ends_with(&winner.dk_id.to_hex()));
    for replica in [&world.a, &world.b] {
        let open = |envelope: &[u8]| replica.vault.open_managed(&item(v2, envelope));
        assert!(open(&winner.envelope).is_ok());
        assert_eq!(open(&loser.envelope).unwrap_err(), Code::SecretRevoked);
        assert_eq!(
            replica
                .vault
                .open_managed(&item(v1, &first.envelope))
                .unwrap_err(),
            Code::SecretRevoked
        );
    }
}
