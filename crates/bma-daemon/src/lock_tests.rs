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
fn the_holder_is_told_only_when_no_other_lock_has_that_number() {
    assert_eq!(holds(LOCKS, 500, 42), Some(true));
    for other in [43, 77] {
        assert_eq!(holds(LOCKS, 500, other), Some(false), "{other}");
    }
    // The same number on two disks: which of the two is ours is not said.
    assert_eq!(holds(LOCKS, 600, 42), Some(false));
    assert_eq!(holds(LOCKS, 600, 44), Some(false));
    // A command that asks holds it shared for an instant, and a file nobody has locked.
    assert_eq!(holds(LOCKS, 700, 45), None);
    assert_eq!(holds(LOCKS, 5, 42), None);
}
