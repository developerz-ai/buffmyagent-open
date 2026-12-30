//! The memory of a child process, searched for two keys: for `keys_leave_memory`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read as _, Seek as _, SeekFrom};
use std::process::Child;

use rustix::process::{Pid, Signal, WaitOptions, kill_process, waitpid};

const PAGE: usize = 4096;

/// Which of `keys` are anywhere in the memory `child` can write to. `None` when this
/// system does not let a parent read its child.
pub fn keys_in(child: &Child, keys: [&[u8]; 2]) -> Option<[bool; 2]> {
    let pid = Pid::from_child(child);
    // Nothing moves while it is read, and no page goes away.
    kill_process(pid, Signal::STOP).unwrap();
    waitpid(Some(pid), WaitOptions::UNTRACED).unwrap();
    let open = |name: &str| std::fs::File::open(format!("/proc/{pid}/{name}"));
    let (mut maps, mut mem) = match (open("maps"), open("mem")) {
        (Ok(maps), Ok(mem)) => (maps, mem),
        (Err(error), _) | (_, Err(error)) => {
            let forbidden = error.kind() == std::io::ErrorKind::PermissionDenied;
            let required = std::env::var("BMA_TEST_MEMORY_REQUIRED").as_deref() == Ok("1");
            assert!(
                forbidden && !required,
                "the process cannot be read: {error}"
            );
            eprintln!("skipped: a parent may not read its child on this system: {error}");
            return None;
        }
    };
    let mut found = [false; 2];
    let mut listed = String::new();
    maps.read_to_string(&mut listed).unwrap();
    for line in listed.lines() {
        let mut fields = line.split_whitespace();
        let (range, rights) = (fields.next().unwrap(), fields.next().unwrap());
        if !rights.starts_with("rw") {
            continue;
        }
        let (from, to) = range.split_once('-').unwrap();
        let at = |text: &str| u64::from_str_radix(text, 16).unwrap();
        mem.seek(SeekFrom::Start(at(from))).unwrap();
        let here = find_in(&mut mem, at(to) - at(from), keys);
        let here = here.unwrap_or_else(|error| panic!("{line}: {error}"));
        found = [found[0] | here[0], found[1] | here[1]];
    }
    kill_process(pid, Signal::CONT).unwrap();
    Some(found)
}

/// Which of `keys` are in the next `size` bytes of `memory`. A page at a time, behind the end of
/// the one before: a key may lie across the two.
fn find_in(
    memory: &mut impl std::io::Read,
    size: u64,
    keys: [&[u8]; 2],
) -> std::io::Result<[bool; 2]> {
    let overlap = keys[0].len().max(keys[1].len()) - 1;
    let mut held = vec![0; overlap + PAGE];
    let mut found = [false; 2];
    for _ in (0..size).step_by(PAGE) {
        held.copy_within(PAGE.., 0);
        memory.read_exact(&mut held[overlap..])?;
        // Most pages were never written to.
        if held.iter().any(|byte| *byte != 0) {
            for (key, found) in keys.iter().zip(&mut found) {
                *found |= held.windows(key.len()).any(|bytes| bytes == *key);
            }
        }
    }
    Ok(found)
}

#[test]
fn the_check_sees_a_key_wherever_it_lies_and_an_error() {
    let keys: [&[u8]; 2] = [&[0xA5; 32], b"another-key-of-the-same-length-3"];
    let size = 3 * PAGE as u64;
    for at in [0, 100, PAGE - 32, PAGE - 31, PAGE - 1, PAGE, 3 * PAGE - 32] {
        for n in [0, 1] {
            let mut memory = vec![0; 3 * PAGE];
            memory[at..at + 32].copy_from_slice(keys[n]);
            let found = find_in(&mut memory.as_slice(), size, keys).unwrap();
            assert_eq!(found, [n == 0, n == 1], "key {n} at {at}");
        }
    }
    let empty = vec![0; 3 * PAGE];
    assert_eq!(
        find_in(&mut empty.as_slice(), size, keys).unwrap(),
        [false; 2]
    );
    assert!(find_in(&mut &empty[..PAGE + 1], size, keys).is_err());
}
