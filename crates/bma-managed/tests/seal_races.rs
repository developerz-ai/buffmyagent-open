//! Races and lost answers around a seal, an activation and a token read, each played out in a
//! fixed order: none of them strands a candidate or answers the wrong refusal.
#![cfg(test)]

use std::sync::Arc;

use bma_keysvc::KeyService;
use bma_managed::testing::{Interposed, KEY_ID, USER, World, activation, address, item, plain};
use bma_managed::{SealRequest, TokenSeal, TokenSlot};
use bma_resolve::ManagedKeys;
use bma_types::Code;
use bma_vault::{Injection, ItemBinding};
use zeroize::Zeroizing;

const VALUE: &[u8] = b"not-a-real-token-0001";

fn count(world: &World, prefix: &str) -> usize {
    world.a.keys.list(prefix).unwrap().len()
}

fn tokens(value: &[u8]) -> TokenSeal {
    TokenSeal {
        value: Zeroizing::new(value.to_vec()),
        binding: ItemBinding {
            hosts: vec!["api.example.com".into(), "auth.example.com".into()],
            ports: vec![443],
            allow_private: false,
            database: None,
        },
        inject: Injection::OauthAccessToken,
        tags: vec![],
        entered_by: USER.into(),
    }
}

/// A seal checks the org key, then another replica rotates it (step 1, the listing of step 2,
/// step 3), then the seal writes its candidate under the old key: nothing opened it any more.
#[test]
fn a_candidate_written_during_a_whole_rotation_is_wrapped_again_under_the_new_key() {
    let dir = tempfile::tempdir().unwrap();
    let world = Arc::new(World::open(dir.path()));
    let now = world.clock.now();
    world.seal_active(&world.a, address(1, 7, 1), &plain(VALUE, now));
    let stalled = Interposed::over(world.a.keys.clone());
    let sealer = world.vault_over(stalled.clone());
    // The sealer has loaded the org's key within its 10 s: the reload below is not refused.
    let warm = address(1, 8, 1);
    let entry = world.entry(warm, &plain(VALUE, now));
    let request = |address, entry| SealRequest {
        address,
        key_id: KEY_ID,
        entry,
    };
    sealer.seal(&request(warm, &entry)).unwrap();

    let at = address(1, 9, 1);
    let entry = world.entry(at, &plain(VALUE, now));
    let other = world.clone();
    stalled.before_put("dk/", move || {
        other.b.vault.rotate_org(at.org).unwrap();
    });
    let sealed = sealer.seal(&request(at, &entry)).unwrap();

    let cold = world.cold_replica();
    cold.vault.activate(&activation(at, &sealed)).unwrap();
    assert!(cold.vault.open_managed(&item(at, &sealed.envelope)).is_ok());
}

/// The write of `consumed/…` lands and its answer is lost. The seal used to delete its candidate
/// and fail, and the retry was a replay: the person's entry was spent for nothing.
#[test]
fn a_seal_whose_marker_landed_with_its_answer_lost_still_answers_its_envelope() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let at = address(1, 7, 1);
    let entry = world.entry(at, &plain(VALUE, world.clock.now()));
    let request = SealRequest {
        address: at,
        key_id: KEY_ID,
        entry: &entry,
    };
    let stalled = Interposed::over(world.a.keys.clone());
    let sealer = world.vault_over(stalled.clone());
    stalled.lose_answer_of_put("consumed/");
    let sealed = sealer.seal(&request).unwrap();
    assert_eq!((count(&world, "consumed/"), count(&world, "dk/")), (1, 1));

    // The entry is spent all the same: a replay is refused, and takes nothing with it.
    assert_eq!(
        world.b.vault.seal(&request).unwrap_err(),
        Code::BrokerRequestReplayed
    );
    assert_eq!(count(&world, "dk/"), 1);
    world.b.vault.activate(&activation(at, &sealed)).unwrap();
    assert!(
        world
            .b
            .vault
            .open_managed(&item(at, &sealed.envelope))
            .is_ok()
    );
}

/// Two replicas activate two candidates of one version. The loser read the pointer first, and
/// by the time it fetches its candidate the winner's `retire` has deleted it: that is a lost
/// race (`X_SECRET_VERSION_CONFLICT`), not an envelope that does not open.
#[test]
fn the_loser_of_an_activation_whose_candidate_the_winner_retired_reads_a_conflict() {
    let dir = tempfile::tempdir().unwrap();
    let world = Arc::new(World::open(dir.path()));
    let now = world.clock.now();
    let v2 = address(1, 7, 2);
    world.seal_active(&world.a, address(1, 7, 1), &plain(VALUE, now));
    let mine = world.seal(&world.a, v2, &plain(VALUE, now));
    let theirs = world.seal(&world.b, v2, &plain(VALUE, now));

    let stalled = Interposed::over(world.a.keys.clone());
    let slow = world.vault_over(stalled.clone());
    let (other, winner) = (world.clone(), theirs.clone());
    stalled.before_get("dk/", move || {
        other.b.vault.activate(&activation(v2, &winner)).unwrap();
    });
    assert_eq!(
        slow.activate(&activation(v2, &mine)).unwrap_err(),
        Code::SecretVersionConflict
    );
    // An envelope that does not open under its candidate is still what it was.
    let v3 = address(1, 7, 3);
    let next = world.seal(&world.a, v3, &plain(VALUE, now));
    let mut forged = activation(v3, &next);
    forged.envelope = &theirs.envelope;
    assert_eq!(
        world.a.vault.activate(&forged).unwrap_err(),
        Code::SecretDecryptFailed
    );
}

/// A token read finds the pointer at version 1; a refresh on another replica stores version 2
/// and deletes version 1's envelope before the read fetches it. The read goes round again.
#[test]
fn a_token_read_follows_a_refresh_that_deleted_the_envelope_it_was_about_to_fetch() {
    let dir = tempfile::tempdir().unwrap();
    let world = Arc::new(World::open(dir.path()));
    let slot = TokenSlot::from_digest(
        address(1, 0, 1).org,
        address(1, 7, 1).secret.as_u128().to_be_bytes(),
    );
    assert_eq!(
        world.a.vault.put_tokens(slot, None, tokens(b"token-set-1")),
        Ok(1)
    );
    let stalled = Interposed::over(world.a.keys.clone());
    let reader = world.vault_over(stalled.clone());
    let other = world.clone();
    stalled.before_get("oauth/", move || {
        let stored = other
            .b
            .vault
            .put_tokens(slot, Some(1), tokens(b"token-set-2"));
        assert_eq!(stored, Ok(2));
    });
    let current = reader.current_tokens(slot).unwrap().unwrap();
    assert_eq!(
        (current.version, &current.value[..]),
        (2, &b"token-set-2"[..])
    );
}
