//! Who holds a lock, by the system's list.

use super::holds;

const LOCKS: &str = "\
1: POSIX  ADVISORY  WRITE 77 08:01:500 0 EOF
2: FLOCK  ADVISORY  WRITE 42 08:01:500 0 EOF
2: -> FLOCK  ADVISORY  WRITE 43 08:01:500 0 EOF
3: FLOCK  ADVISORY  WRITE 42 08:01:600 0 EOF
4: FLOCK  ADVISORY  WRITE 44 08:02:600 0 EOF
5: FLOCK  ADVISORY  READ  45 08:01:700 0 EOF
";

#[test]
fn the_holder_of_a_lock_is_the_one_listed_for_that_file() {
    assert_eq!(holds(LOCKS, "08:01", 500, 42), Some(true));
    for other in [43, 77] {
        assert_eq!(holds(LOCKS, "08:01", 500, other), Some(false), "{other}");
    }
    // The same number on two disks: each has its own holder, and none is in the other's way.
    for (device, holder, other) in [("08:01", 42, 44), ("08:02", 44, 42)] {
        assert_eq!(holds(LOCKS, device, 600, holder), Some(true), "{device}");
        assert_eq!(holds(LOCKS, device, 600, other), Some(false), "{device}");
    }
    // A command that asks holds it shared for an instant, and a file nobody has locked.
    assert_eq!(holds(LOCKS, "08:01", 700, 45), None);
    assert_eq!(holds(LOCKS, "08:01", 5, 42), None);
}

#[test]
fn a_device_that_is_listed_otherwise_leaves_no_doubt_or_no_answer() {
    assert_eq!(holds(LOCKS, "00:2f", 500, 42), Some(true));
    assert_eq!(holds(LOCKS, "00:2f", 500, 43), Some(false));
    // Two files of that number, and nothing says which is ours.
    assert_eq!(holds(LOCKS, "00:2f", 600, 42), Some(false));
    assert_eq!(holds(LOCKS, "00:2f", 600, 44), Some(false));
}
