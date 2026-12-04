//! The stores every replica shares: single-use nonces, the refresh lease, sealed token sets.
#![cfg(test)]

use bma_keysvc::KeyService;
use std::sync::Arc;

use bma_managed::testing::{Interposed, USER, World, address};
use bma_managed::{OnceKind, TokenSeal, TokenSlot};
use bma_types::Code;
use bma_vault::{Injection, ItemBinding};
use zeroize::Zeroizing;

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

#[test]
fn an_approval_nonce_is_consumed_once_across_replicas() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let org = address(1, 0, 1).org;
    let exp = world.clock.now() + 600;
    let consume = |replica: &bma_managed::testing::Replica, org, nonce, exp| {
        replica
            .vault
            .consume_once(org, OnceKind::Approval, nonce, exp)
    };
    consume(&world.a, org, "nonce-1", exp).unwrap();
    // The replay lands on the second replica.
    for replica in [&world.b, &world.a] {
        assert_eq!(
            consume(replica, org, "nonce-1", exp).unwrap_err(),
            Code::HelperApprovalRefused
        );
    }
    // Another org's nonce and another nonce are their own.
    consume(&world.b, address(2, 0, 1).org, "nonce-1", exp).unwrap();
    consume(&world.b, org, "nonce-2", exp).unwrap();
    // Expired, too far away, or not a name: refused, nothing written.
    let now = world.clock.now();
    assert_eq!(
        consume(&world.a, org, "nonce-3", now).unwrap_err(),
        Code::HelperApprovalRefused
    );
    for (nonce, exp) in [("nonce-3", now + 86_401), ("a/b", exp), ("", exp)] {
        assert_eq!(
            consume(&world.a, org, nonce, exp).unwrap_err(),
            Code::SecretValueInvalid
        );
    }
    // When the key store does not answer, nothing is released.
    world.a.keys.fail_after(0);
    assert_eq!(
        consume(&world.a, org, "nonce-4", exp).unwrap_err(),
        Code::SecretSourceUnavailable
    );
    world.a.keys.heal();
    assert_eq!(world.a.keys.list("approvals/").unwrap().len(), 3);
}

#[test]
fn a_lease_has_one_holder_until_it_is_released_or_expires() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let org = address(1, 0, 1).org;
    let held = world.a.vault.acquire_lease(org, "oauth-1", 30).unwrap();
    assert_eq!(held.until(), world.clock.now() + 30);
    for replica in [&world.b, &world.a] {
        assert_eq!(
            replica.vault.acquire_lease(org, "oauth-1", 30).unwrap_err(),
            Code::SecretLocked
        );
    }
    assert!(world.b.vault.acquire_lease(org, "oauth-2", 30).is_ok());
    // Released: the next one takes it. Dropped: the same.
    held.release().unwrap();
    drop(world.b.vault.acquire_lease(org, "oauth-1", 30).unwrap());
    let crashed = world.a.vault.acquire_lease(org, "oauth-1", 30).unwrap();
    // A holder that never lets go loses the lease when it expires, to exactly one taker.
    world.clock.advance(29);
    assert_eq!(
        world.b.vault.acquire_lease(org, "oauth-1", 30).unwrap_err(),
        Code::SecretLocked
    );
    world.clock.advance(1);
    let cold = world.cold_replica();
    let (one, two) = std::thread::scope(|scope| {
        let one = scope.spawn(|| world.b.vault.acquire_lease(org, "oauth-1", 30));
        let two = scope.spawn(|| cold.vault.acquire_lease(org, "oauth-1", 30));
        (one.join().unwrap(), two.join().unwrap())
    });
    assert_eq!(usize::from(one.is_ok()) + usize::from(two.is_ok()), 1);
    // The late holder's release does not take the new holder's lease away.
    crashed.release().unwrap();
    assert_eq!(
        world.a.vault.acquire_lease(org, "oauth-1", 30).unwrap_err(),
        Code::SecretLocked
    );
    assert_eq!(
        world
            .a
            .vault
            .acquire_lease(org, "not/a/name", 30)
            .unwrap_err(),
        Code::SecretValueInvalid
    );
}

#[test]
fn a_token_set_is_sealed_read_back_and_forgotten() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let slot = TokenSlot::from_digest(
        address(1, 0, 1).org,
        address(1, 7, 1).secret.as_u128().to_be_bytes(),
    );
    assert!(world.b.vault.current_tokens(slot).unwrap().is_none());
    let first = b"{\"access_token\":\"not-a-real-token-1\"}";
    let second = b"{\"access_token\":\"not-a-real-token-2\"}";
    assert_eq!(
        world.a.vault.put_tokens(slot, None, tokens(first)).unwrap(),
        1
    );
    let current = world.b.vault.current_tokens(slot).unwrap().unwrap();
    assert_eq!((current.version, &current.value[..]), (1, &first[..]));
    // A writer with a stale view is refused and leaves nothing behind.
    for stale in [None, Some(2)] {
        assert_eq!(
            world
                .b
                .vault
                .put_tokens(slot, stale, tokens(second))
                .unwrap_err(),
            Code::SecretVersionConflict
        );
    }
    assert_eq!(
        world
            .b
            .vault
            .put_tokens(slot, Some(1), tokens(second))
            .unwrap(),
        2
    );
    let current = world.a.vault.current_tokens(slot).unwrap().unwrap();
    assert_eq!((current.version, &current.value[..]), (2, &second[..]));
    // One envelope and one key are kept: the active version's. Neither holds a clear token.
    let keys = world.a.keys.as_ref();
    let envelopes = keys.list("oauth/").unwrap();
    assert_eq!((envelopes.len(), keys.list("dk/").unwrap().len()), (1, 1));
    let stored = keys.get(&envelopes[0].name).unwrap().unwrap().bytes;
    assert!(!stored.windows(8).any(|w| w == b"not-a-re"));

    assert!(world.a.vault.forget_tokens(slot).unwrap());
    assert!(world.b.vault.current_tokens(slot).unwrap().is_none());
    assert!(keys.list("oauth/").unwrap().is_empty() && keys.list("dk/").unwrap().is_empty());
    assert!(!world.b.vault.forget_tokens(slot).unwrap());
    // A forgotten slot stays forgotten: a new authorization takes a new secret id.
    assert_eq!(
        world
            .a
            .vault
            .put_tokens(slot, None, tokens(first))
            .unwrap_err(),
        Code::SecretRevoked
    );
}

#[test]
fn two_replicas_refreshing_one_token_set_leave_one_envelope_and_its_key() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let slot = TokenSlot::from_digest(
        address(1, 0, 1).org,
        address(1, 7, 1).secret.as_u128().to_be_bytes(),
    );
    world
        .a
        .vault
        .put_tokens(slot, None, tokens(b"refresh-0"))
        .unwrap();
    let (from_a, from_b) = std::thread::scope(|scope| {
        let a = scope.spawn(|| {
            world
                .a
                .vault
                .put_tokens(slot, Some(1), tokens(b"refresh-a"))
        });
        let b = scope.spawn(|| {
            world
                .b
                .vault
                .put_tokens(slot, Some(1), tokens(b"refresh-b"))
        });
        (a.join().unwrap(), b.join().unwrap())
    });
    let winner: &[u8] = match (from_a, from_b) {
        (Ok(2), Err(Code::SecretVersionConflict)) => b"refresh-a",
        (Err(Code::SecretVersionConflict), Ok(2)) => b"refresh-b",
        other => panic!("exactly one refresh wins: {other:?}"),
    };
    // The activated envelope opens on both replicas, and the loser's key object and envelope
    // are gone: no envelope is left paired with another key.
    for replica in [&world.a, &world.b] {
        let current = replica.vault.current_tokens(slot).unwrap().unwrap();
        assert_eq!((current.version, &current.value[..]), (2, winner));
    }
    let keys = world.a.keys.as_ref();
    let (envelopes, data_keys) = (keys.list("oauth/").unwrap(), keys.list("dk/").unwrap());
    assert_eq!((envelopes.len(), data_keys.len()), (1, 1));
    let id = |name: &str| name.rsplit('/').next().unwrap().to_owned();
    assert_eq!(
        id(envelopes[0].name.as_str()),
        id(data_keys[0].name.as_str())
    );
}

#[test]
fn a_refresh_that_loses_after_it_sealed_deletes_its_own_key_and_envelope() {
    let dir = tempfile::tempdir().unwrap();
    let world = Arc::new(World::open(dir.path()));
    let slot = TokenSlot::from_digest(
        address(1, 0, 1).org,
        address(1, 7, 1).secret.as_u128().to_be_bytes(),
    );
    world
        .a
        .vault
        .put_tokens(slot, None, tokens(b"refresh-0"))
        .unwrap();
    // The slow replica has checked the pointer and is about to write its candidate when the
    // other replica's whole refresh lands.
    let stalled = Interposed::over(world.b.keys.clone());
    let slow = world.vault_over(stalled.clone());
    let fast = world.clone();
    stalled.before_put("dk/", move || {
        let put = fast.a.vault.put_tokens(slot, Some(1), tokens(b"refresh-a"));
        assert_eq!(put.unwrap(), 2);
    });
    assert_eq!(
        slow.put_tokens(slot, Some(1), tokens(b"refresh-b"))
            .unwrap_err(),
        Code::SecretVersionConflict
    );
    let keys = world.a.keys.as_ref();
    let (envelopes, data_keys) = (keys.list("oauth/").unwrap(), keys.list("dk/").unwrap());
    assert_eq!((envelopes.len(), data_keys.len()), (1, 1));
    let current = slow.current_tokens(slot).unwrap().unwrap();
    assert_eq!(
        (current.version, &current.value[..]),
        (2, &b"refresh-a"[..])
    );
}
