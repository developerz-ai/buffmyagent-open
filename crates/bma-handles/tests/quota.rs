#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Bounds: the enrolment budget evicts the oldest and says so; a handle over its limit fails with
//! a clear code and leaves no file; two writers racing past the budget never both get in.

mod support;

use std::sync::Arc;
use std::thread;

use bma_exec::HandleSink;
use bma_handles::Settings;
use bma_types::Code;
use bytes::Bytes;
use support::{NOW, World, files, owner};

const MIB: u64 = 1024 * 1024;

#[test]
fn settings_outside_their_ranges_are_refused() {
    assert_eq!(Settings::default().enrolment_bytes(), 1024 * MIB);
    assert_eq!(Settings::default().handle_bytes(), 256 * MIB);
    assert_eq!(Settings::default().ttl_seconds(), 86_400);
    for (ttl, enrolment, handle) in [
        (86_400, 63 * MIB, 16 * MIB),
        (86_400, 16 * 1024 * MIB + 1, 16 * MIB),
        (86_400, 64 * MIB, 257 * MIB),
        (86_400, 64 * MIB, 128 * MIB),
        (59, 64 * MIB, 16 * MIB),
        (8 * 86_400, 64 * MIB, 16 * MIB),
    ] {
        assert_eq!(
            Settings::new(ttl, enrolment, handle).unwrap_err(),
            Code::HelperEnrolmentInvalid
        );
    }
    assert!(Settings::new(60, 64 * MIB, 64 * MIB).is_ok());
    assert!(Settings::new(86_400, 16 * 1024 * MIB, 256 * MIB).is_ok());
}

#[test]
fn filling_past_the_quota_evicts_the_oldest_and_warns() {
    let world = World::with(Settings::new(86_400, 64 * MIB, 16 * MIB).unwrap());
    let me = owner(1, "p");
    let body = vec![7u8; 16 * MIB as usize];
    let ids: Vec<_> = (0..4)
        .map(|_| world.store.put_typed(&me, &body, None, NOW).unwrap())
        .collect();
    assert!(ids.iter().all(|stored| !stored.evicted));
    assert_eq!(world.store.bytes(), 64 * MIB);
    let fifth = world.store.put_typed(&me, &body, None, NOW).unwrap();
    assert!(fifth.evicted, "the result that caused the eviction says so");
    assert_eq!(
        world.store.read(&me, &ids[0].id, 0, 1, NOW).unwrap_err(),
        Code::BrokerHandleNotFound
    );
    for kept in &ids[1..] {
        assert_eq!(
            world.store.read(&me, &kept.id, 0, 1, NOW).unwrap(),
            &[7u8][..]
        );
    }
    assert_eq!(world.store.bytes(), 64 * MIB);
    assert_eq!(files(&world.handles_dir()).len(), 4);
}

#[test]
fn a_handle_over_256_mib_fails_the_write_and_leaves_no_file() {
    // Zero pages nobody writes: the body costs no memory.
    static ZERO: [u8; 256 * 1024 * 1024 + 1] = [0; 256 * 1024 * 1024 + 1];
    let world = World::new();
    let refused = world
        .store
        .put(&owner(1, "p"), Bytes::from_static(&ZERO), NOW);
    assert_eq!(refused.unwrap_err(), Code::HostResponseTooLarge);
    assert!(files(&world.handles_dir()).is_empty());
    assert_eq!(world.store.bytes(), 0);
}

#[test]
fn a_stream_that_grows_past_the_limit_is_removed_not_cut() {
    let world = World::with(Settings::new(86_400, 64 * MIB, MIB).unwrap());
    let mut writer = world.store.writer(&owner(1, "p"), None).unwrap();
    writer.write(&vec![1u8; 700 * 1024]).unwrap();
    assert_eq!(files(&world.handles_dir()).len(), 1, "chunks were written");
    assert_eq!(
        writer.write(&vec![1u8; 400 * 1024]).unwrap_err(),
        Code::HostResponseTooLarge
    );
    assert!(files(&world.handles_dir()).is_empty(), "no cut file");
    assert_eq!(writer.write(b"more").unwrap_err(), Code::HelperBusy);
    drop(writer);
    assert_eq!(world.store.bytes(), 0);
    // Dropping an unfinished writer removes its file too.
    let mut writer = world.store.writer(&owner(1, "p"), None).unwrap();
    writer.write(&vec![1u8; 200 * 1024]).unwrap();
    drop(writer);
    assert!(files(&world.handles_dir()).is_empty());
    // And the budget it reserved is free again: a full-size write fits.
    world
        .store
        .put_typed(&owner(1, "p"), &vec![2u8; MIB as usize], None, NOW)
        .unwrap();
}

#[test]
fn racing_writers_never_hold_more_than_the_budget() {
    let world = World::with(Settings::new(86_400, 64 * MIB, 8 * MIB).unwrap());
    let store = Arc::clone(&world.store);
    let body = Arc::new(vec![3u8; 4 * MIB as usize]);
    let workers: Vec<_> = (0..8)
        .map(|n| {
            let store = Arc::clone(&store);
            let body = Arc::clone(&body);
            thread::spawn(move || {
                let me = owner(1, &format!("p{n}"));
                let mut stored = 0;
                for _ in 0..4 {
                    match store.put_typed(&me, &body, None, NOW) {
                        Ok(_) => stored += 1,
                        Err(code) => assert_eq!(code, Code::HelperBusy),
                    }
                    assert!(store.bytes() <= 64 * MIB);
                }
                stored
            })
        })
        .collect();
    let stored: u32 = workers.into_iter().map(|w| w.join().unwrap()).sum();
    assert!(stored >= 8, "most writes got in: {stored}");
    assert!(store.bytes() <= 64 * MIB);
    let on_disk: u64 = files(&world.handles_dir())
        .iter()
        .map(|path| std::fs::metadata(path).unwrap().len())
        .sum();
    assert!(
        on_disk <= 64 * MIB + 64 * MIB / 4096,
        "files hold {on_disk} bytes"
    );
}
