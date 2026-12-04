//! Loading an org key: one load at a time per org, the limit charged only for a load that
//! worked, a reload after the stored key moved, and keys that leave memory on time.
#![cfg(test)]

use std::sync::{Arc, mpsc};
use std::time::Duration;

use bma_keysvc::KeyError;
use bma_keysvc::fake::Op;
use bma_managed::Limits;
use bma_managed::testing::{Interposed, KEY_ID, World, activation, address, item, plain};
use bma_managed::{ManagedVault, SealRequest};
use bma_resolve::ManagedKeys;
use bma_types::Code;

const VALUE: &[u8] = b"not-a-real-token-0001";

/// Two calls for two secrets of one org arrive together on a replica that does not have the
/// org's key. The second used to miss the cache while the first was unwrapping, find the org
/// "loaded within 10 s" and fail with `X_HELPER_BUSY`, although nothing was over the limit.
#[test]
fn calls_that_arrive_together_for_one_org_share_one_load() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let now = world.clock.now();
    let (one, two) = (address(1, 7, 1), address(1, 8, 1));
    let first = item(
        one,
        &world
            .seal_active(&world.a, one, &plain(VALUE, now))
            .envelope,
    );
    let second = item(
        two,
        &world
            .seal_active(&world.a, two, &plain(VALUE, now))
            .envelope,
    );

    let stalled = Interposed::over(world.b.keys.clone());
    let cold: Arc<ManagedVault> = Arc::new(world.vault_over(stalled.clone()));
    let (send, answered) = mpsc::channel();
    let other = cold.clone();
    stalled.before_unwrap(move || {
        let (early, early_answer) = mpsc::channel();
        std::thread::spawn(move || {
            let opened = other.open_managed(&second).map(drop);
            let _ = early.send(opened);
            let _ = send.send(opened);
        });
        // With the load lock the second call waits for the first, so nothing arrives here.
        if let Ok(opened) = early_answer.recv_timeout(Duration::from_millis(300)) {
            assert_eq!(opened, Ok(()), "the second call did not wait for the load");
        }
    });
    cold.open_managed(&first).unwrap();
    assert_eq!(answered.recv().unwrap(), Ok(()));
    assert_eq!(world.b.keys.count(Op::Unwrap, "{\"org\""), 1);
    assert_eq!(cold.metrics().rate_limited, 0);
}

/// One key service timeout used to lock the org out for 10 s with no key in memory.
#[test]
fn a_load_that_failed_is_not_the_orgs_one_load_of_ten_seconds() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let at = address(1, 7, 1);
    let sealed = world.seal_active(&world.a, at, &plain(VALUE, world.clock.now()));
    let used = item(at, &sealed.envelope);
    world.b.keys.fail_next(Op::Unwrap, KeyError::Unavailable);
    assert_eq!(
        world.b.vault.open_managed(&used).unwrap_err(),
        Code::SecretSourceUnavailable
    );
    assert!(world.b.vault.open_managed(&used).is_ok());
    assert_eq!(world.b.vault.metrics().rate_limited, 0);
}

/// A writer that loaded the org key a moment ago, then finds it rotated by another replica, has
/// to wrap under the new key now: it is not refused for 10 s.
#[test]
fn a_writer_reloads_at_once_when_the_stored_key_moved() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let now = world.clock.now();
    world.seal_active(&world.a, address(1, 7, 1), &plain(VALUE, now));
    // B loads the org's key: its one load beyond the cache for these 10 s.
    let early = world.seal(&world.b, address(1, 8, 1), &plain(VALUE, now));
    world.a.vault.rotate_org(address(1, 7, 1).org).unwrap();
    let late = address(1, 9, 1);
    let entry = world.entry(late, &plain(VALUE, now));
    let sealed = world
        .b
        .vault
        .seal(&SealRequest {
            address: late,
            key_id: KEY_ID,
            entry: &entry,
        })
        .unwrap();
    // Both of B's candidates open under the org's key of now.
    let cold = world.cold_replica();
    cold.vault.activate(&activation(late, &sealed)).unwrap();
    cold.vault
        .activate(&activation(address(1, 8, 1), &early))
        .unwrap();
    assert_eq!(world.b.vault.metrics().rate_limited, 0);
}

/// An org used once kept its unwrapped key in memory until the process ended, and a data key
/// stayed beside its pointer with no time limit at all.
#[test]
fn keys_leave_memory_after_five_minutes_whichever_org_is_used_next() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let now = world.clock.now();
    let (mine, theirs) = (address(1, 7, 1), address(2, 7, 1));
    let first = item(
        mine,
        &world
            .seal_active(&world.a, mine, &plain(VALUE, now))
            .envelope,
    );
    let second = item(
        theirs,
        &world
            .seal_active(&world.a, theirs, &plain(VALUE, now))
            .envelope,
    );
    let kept = Limits::default().org_key_cache_secs;
    let in_memory = || {
        let read = world.b.vault.metrics();
        (read.org_keys_in_memory, read.data_keys_in_memory)
    };

    world.b.vault.open_managed(&first).unwrap();
    world.b.vault.open_managed(&first).unwrap();
    assert_eq!(world.b.vault.metrics().data_key_cache_hits, 1);
    assert_eq!(in_memory(), (1, 1));
    // Org 1 is never asked for again. Using org 2 after the 5 minutes drops org 1's key.
    world.clock.advance(kept);
    world.b.vault.open_managed(&second).unwrap();
    assert_eq!(in_memory().0, 1, "only org 2's key is in memory");
    // The sweep tick drops what nothing touched: org 1's data key now, org 2's keys in time.
    world.b.vault.forget_expired_keys().unwrap();
    assert_eq!(in_memory(), (1, 1));
    world.clock.advance(kept - 1);
    world.b.vault.forget_expired_keys().unwrap();
    assert_eq!(in_memory(), (1, 1));
    world.clock.advance(1);
    assert_eq!(
        world.b.vault.sweep_in_turn(60).unwrap().map(|_| ()),
        Some(())
    );
    assert_eq!(in_memory(), (0, 0));
    // A data key past its time is not served from memory on its secret's next use either.
    world.b.vault.open_managed(&second).unwrap();
    world.clock.advance(kept);
    world.b.vault.open_managed(&second).unwrap();
    assert_eq!(world.b.vault.metrics().data_key_cache_hits, 1);
}

/// Review round 2 (A7): a thread that read `orgkeys/<org>` before a rotation moved it, and gets
/// to load it after another thread loaded the newer object, takes the keys in memory. It used to
/// be refused `X_HELPER_BUSY` by the per-org rule while current keys sat in memory.
#[test]
fn a_reader_with_a_stale_read_takes_the_newer_keys_another_thread_loaded() {
    let dir = tempfile::tempdir().unwrap();
    let world = Arc::new(World::open(dir.path()));
    let now = world.clock.now();
    let (first, second) = (address(1, 7, 1), address(1, 8, 1));
    let one = world.seal_active(&world.a, first, &plain(VALUE, now));
    let two = world.seal_active(&world.a, second, &plain(VALUE, now));
    world.clock.advance(60);

    let stalled = Interposed::over(world.b.keys.clone());
    let reader = Arc::new(world.vault_over(stalled.clone()));
    let (other, inner, used) = (world.clone(), reader.clone(), item(second, &two.envelope));
    // Right after the reader's own read of the org key object: a rotation starts on another
    // replica (the object moves), and a second call on this replica loads the moved object.
    stalled.after_get("orgkeys/", move || {
        let started = other
            .a
            .vault
            .rotate_org_while(second.org, &|| false)
            .unwrap();
        assert!(!started.complete);
        assert!(inner.open_managed(&used).is_ok());
    });
    let opened = reader.open_managed(&item(first, &one.envelope));
    assert!(opened.is_ok(), "{:?}", opened.err());
    assert_eq!(reader.metrics().rate_limited, 0);
}
