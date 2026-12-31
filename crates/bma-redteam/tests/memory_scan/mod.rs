//! The memory of a child process, searched for two keys: for `keys_leave_memory`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Result;
use std::os::unix::fs::FileExt as _;
use std::process::Child;

use rustix::process::{Pid, Signal, WaitOptions, kill_process, waitpid};

const PAGE: usize = 4096;
/// In a page's entry of `/proc/<pid>/pagemap`: it is a guard (`MADV_GUARD_INSTALL`; Linux 6.15 says
/// so).
const GUARD: u64 = 1 << 58;

/// Which of `keys` are anywhere in the memory `child` can write to. `None` when this
/// system does not let a parent read its child.
///
/// Newer C libraries end a thread's stack with a guard inside its mapping, not with a mapping of its
/// own: it is listed as writable, and nobody can read it, the process neither. Stacks side by side are
/// one mapping, so it may lie anywhere in there. Such pages are passed over, by the kernel's word
/// alone.
pub fn keys_in(child: &Child, keys: [&[u8]; 2]) -> Option<[bool; 2]> {
    let pid = Pid::from_child(child);
    // Nothing moves while it is read, and no page goes away.
    kill_process(pid, Signal::STOP).unwrap();
    waitpid(Some(pid), WaitOptions::UNTRACED).unwrap();
    let place = |name: &str| format!("/proc/{pid}/{name}");
    let open = |name: &str| std::fs::File::open(place(name));
    let (mem, pagemap) = match (open("mem"), open("pagemap")) {
        (Ok(mem), Ok(pagemap)) => (mem, pagemap),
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
    let (mut found, mut read, mut guards) = ([false; 2], 0, 0);
    for line in std::fs::read_to_string(place("maps")).unwrap().lines() {
        let mut fields = line.split_whitespace();
        let (range, rights) = (fields.next().unwrap(), fields.next().unwrap());
        if !rights.starts_with("rw") {
            continue;
        }
        let (from, to) = range.split_once('-').unwrap();
        let page_at = |text: &str| u64::from_str_radix(text, 16).unwrap() / PAGE as u64;
        let pages = page_at(from)..page_at(to);
        read += pages.end - pages.start;
        let here = find_in(
            pages,
            keys,
            |page, into| mem.read_exact_at(into, page * PAGE as u64),
            |page| {
                let mut entry = [0; 8];
                pagemap.read_exact_at(&mut entry, page * 8)?;
                Ok(u64::from_ne_bytes(entry) & GUARD != 0)
            },
        );
        let here = here.unwrap_or_else(|error| panic!("{line}: {error}"));
        found = [found[0] | here.keys[0], found[1] | here.keys[1]];
        guards += here.guards;
    }
    kill_process(pid, Signal::CONT).unwrap();
    eprintln!("{read} pages, {guards} of them guards");
    Some(found)
}

/// What is in some pages.
#[derive(Debug, PartialEq)]
struct Found {
    keys: [bool; 2],
    guards: u64,
}

/// Which of `keys` are in `pages`, which `read` reads by their number. One at a time, behind the end
/// of the one before: a key may lie across the two. A page that cannot be read ends it with the error,
/// unless `guard` says that it is one. That holds nothing, and what lies before it does not go on
/// behind it.
fn find_in(
    pages: std::ops::Range<u64>,
    keys: [&[u8]; 2],
    read: impl Fn(u64, &mut [u8]) -> Result<()>,
    guard: impl Fn(u64) -> Result<bool>,
) -> Result<Found> {
    let overlap = keys[0].len().max(keys[1].len()) - 1;
    let mut held = vec![0; overlap + PAGE];
    let mut found = Found {
        keys: [false; 2],
        guards: 0,
    };
    for page in pages {
        held.copy_within(PAGE.., 0);
        if let Err(error) = read(page, &mut held[overlap..]) {
            if !guard(page)? {
                return Err(error);
            }
            found.guards += 1;
            held.fill(0);
            continue;
        }
        // Most pages were never written to.
        if held.iter().any(|byte| *byte != 0) {
            for (key, found) in keys.iter().zip(&mut found.keys) {
                *found |= held.windows(key.len()).any(|bytes| bytes == *key);
            }
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEYS: [&[u8]; 2] = [&[0xA5; 32], b"another-key-of-the-same-length-3"];
    const PAGES: usize = 4;

    /// [`find_in`] over `memory`, in which the pages `closed` cannot be read and the kernel calls the
    /// pages `guards` that.
    fn find(memory: &[u8], closed: &[u64], guards: &[u64]) -> Option<([bool; 2], u64)> {
        let read = |page: u64, into: &mut [u8]| {
            if closed.contains(&page) {
                // What a read that breaks off leaves behind.
                into.fill(0xA5);
                return Err(std::io::Error::other("closed"));
            }
            let from = usize::try_from(page).unwrap() * PAGE;
            into.copy_from_slice(&memory[from..from + PAGE]);
            Ok(())
        };
        let found = find_in(0..PAGES as u64, KEYS, read, |page| {
            Ok(guards.contains(&page))
        });
        found.ok().map(|found| (found.keys, found.guards))
    }

    fn with(pieces: &[(usize, &[u8])]) -> Vec<u8> {
        let mut memory = vec![0; PAGES * PAGE];
        for (at, bytes) in pieces {
            memory[*at..at + bytes.len()].copy_from_slice(bytes);
        }
        memory
    }

    #[test]
    fn the_check_sees_a_key_wherever_it_lies() {
        let last = PAGES * PAGE - 32;
        for at in [0, 100, PAGE - 32, PAGE - 31, PAGE - 1, PAGE, last] {
            for (n, key) in KEYS.into_iter().enumerate() {
                let found = find(&with(&[(at, key)]), &[], &[]);
                assert_eq!(found, Some(([n == 0, n == 1], 0)), "key {n} at {at}");
            }
        }
        assert_eq!(find(&with(&[]), &[], &[]), Some(([false; 2], 0)));
    }

    #[test]
    fn the_check_sees_a_page_nobody_read() {
        let memory = with(&[]);
        for closed in 0..PAGES as u64 {
            assert_eq!(find(&memory, &[closed], &[]), None, "page {closed}");
            // Another page is one, or not all of those that cannot be read.
            assert_eq!(find(&memory, &[closed], &[(closed + 1) % 4]), None);
            assert_eq!(find(&memory, &[closed, (closed + 1) % 4], &[closed]), None);
        }
    }

    #[test]
    fn the_check_sees_what_lies_beside_a_guard_and_nothing_across_it() {
        for guard in 0..PAGES {
            let closed = [guard as u64];
            for (n, key) in KEYS.into_iter().enumerate() {
                let found = Some(([n == 0, n == 1], 1));
                if guard > 0 {
                    let before = with(&[(guard * PAGE - 32, key)]);
                    assert_eq!(find(&before, &closed, &closed), found, "before {guard}");
                }
                if guard + 1 < PAGES {
                    let behind = with(&[((guard + 1) * PAGE, key)]);
                    assert_eq!(find(&behind, &closed, &closed), found, "behind {guard}");
                }
            }
        }
        // Two halves with a guard between them are no key.
        for key in KEYS {
            let halves = with(&[(PAGE - 16, &key[..16]), (2 * PAGE, &key[16..])]);
            assert_eq!(find(&halves, &[1], &[1]), Some(([false; 2], 1)));
        }
        // As many as there are, wherever they are.
        assert_eq!(
            find(&with(&[]), &[0, 2, 3], &[0, 2, 3]),
            Some(([false; 2], 3))
        );
    }
}
