#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! A handle file changed behind the store's back: flipped bits, a cut, chunks moved between two
//! handles or within one, the file swapped for a link or a copy. Each answers the unknown-handle
//! refusal (never other bytes, never a panic) and the handle is gone after.

mod support;

use std::fs::{self, OpenOptions};
use std::os::unix::fs::FileExt;
use std::path::PathBuf;

use bma_exec::HandleSink;
use bma_types::Code;
use support::{NOW, World, owner};

const SEALED: u64 = 64 * 1024 + 16;

fn two_handles() -> (World, String, String, PathBuf, PathBuf) {
    let world = World::new();
    let me = owner(1, "p");
    let a = world.put(&me, &vec![b'a'; 3 * 64 * 1024]);
    let b = world.put(&me, &vec![b'b'; 3 * 64 * 1024]);
    let (pa, pb) = (world.handles_dir().join(&a), world.handles_dir().join(&b));
    (world, a, b, pa, pb)
}

fn chunk(path: &PathBuf, index: u64) -> Vec<u8> {
    let mut out = vec![0; SEALED as usize];
    fs::File::open(path)
        .unwrap()
        .read_exact_at(&mut out, index * SEALED)
        .unwrap();
    out
}

fn put_chunk(path: &PathBuf, index: u64, bytes: &[u8]) {
    let file = OpenOptions::new().write(true).open(path).unwrap();
    file.write_all_at(bytes, index * SEALED).unwrap();
}

fn assert_gone(world: &World, id: &str, path: &PathBuf) {
    let me = owner(1, "p");
    assert_eq!(
        world.store.read(&me, id, 0, 16, NOW).unwrap_err(),
        Code::BrokerHandleNotFound
    );
    assert_eq!(
        world.store.read(&me, id, 0, 16, NOW).unwrap_err(),
        Code::BrokerHandleNotFound
    );
    assert!(
        fs::symlink_metadata(path).is_err(),
        "the bad file was removed"
    );
}

#[test]
fn a_flipped_bit_reads_as_unknown() {
    let (world, a, _, pa, _) = two_handles();
    let mut first = chunk(&pa, 1);
    first[100] ^= 1;
    put_chunk(&pa, 1, &first);
    // Chunk 0 still opens; the bad chunk is found when it is read.
    assert_eq!(
        world.store.read(&owner(1, "p"), &a, 0, 1, NOW).unwrap(),
        &b"a"[..]
    );
    assert_eq!(
        world
            .store
            .read(&owner(1, "p"), &a, 64 * 1024, 1, NOW)
            .unwrap_err(),
        Code::BrokerHandleNotFound
    );
    assert_gone(&world, &a, &pa);
}

#[test]
fn a_cut_file_reads_as_unknown() {
    let (world, a, _, pa, _) = two_handles();
    OpenOptions::new()
        .write(true)
        .open(&pa)
        .unwrap()
        .set_len(SEALED + 5)
        .unwrap();
    assert_gone(&world, &a, &pa);
}

#[test]
fn a_chunk_moved_from_another_handle_reads_as_unknown() {
    let (world, a, b, pa, _) = two_handles();
    put_chunk(&pa, 0, &chunk(&world.handles_dir().join(&b), 0));
    assert_gone(&world, &a, &pa);
    // The handle the chunk came from is untouched.
    assert_eq!(
        world.store.read(&owner(1, "p"), &b, 0, 1, NOW).unwrap(),
        &b"b"[..]
    );
}

#[test]
fn chunks_reordered_within_a_handle_read_as_unknown() {
    let (world, a, _, pa, _) = two_handles();
    let (zero, one) = (chunk(&pa, 0), chunk(&pa, 1));
    put_chunk(&pa, 0, &one);
    put_chunk(&pa, 1, &zero);
    assert_gone(&world, &a, &pa);
}

#[test]
fn a_file_swapped_for_a_link_to_an_identical_copy_reads_as_unknown() {
    let (world, a, _, pa, _) = two_handles();
    let copy = world.dir.path().join("copy");
    fs::copy(&pa, &copy).unwrap();
    fs::remove_file(&pa).unwrap();
    std::os::unix::fs::symlink(&copy, &pa).unwrap();
    assert_gone(&world, &a, &pa);
    assert!(copy.exists(), "the link's target is not ours to remove");
}

#[test]
fn a_file_swapped_for_an_identical_copy_reads_as_unknown() {
    let (world, a, _, pa, _) = two_handles();
    let copy = world.dir.path().join("copy");
    fs::copy(&pa, &copy).unwrap();
    fs::remove_file(&pa).unwrap();
    fs::rename(&copy, &pa).unwrap();
    assert_gone(&world, &a, &pa);
}
