//! The marked-block replace: only the bytes between the markers change.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_paths::{BlockError, END_MARKER, START_MARKER, replace_block};

fn doc(inner: &str) -> String {
    format!("# Mine\r\nkeep  this\u{200B} exactly\n{START_MARKER}{inner}{END_MARKER}\ntail\n\n")
}

#[test]
fn text_outside_the_markers_is_byte_identical_after_an_update() {
    let before = doc("\nold block\n");
    let after = replace_block(&before, "\nnew block\nsecond line\n").unwrap();
    assert_eq!(after, doc("\nnew block\nsecond line\n"));
    let start = before.find(START_MARKER).unwrap() + START_MARKER.len();
    assert_eq!(after.as_bytes()[..start], before.as_bytes()[..start]);
    let tail = before.len() - before.find(END_MARKER).unwrap();
    assert_eq!(
        after.as_bytes()[after.len() - tail..],
        before.as_bytes()[before.len() - tail..]
    );
    // Applying it twice is the same as once.
    assert_eq!(
        replace_block(&after, "\nnew block\nsecond line\n").unwrap(),
        after
    );
    assert_eq!(replace_block(&doc(""), "x").unwrap(), doc("x"));
}

#[test]
fn missing_markers_are_an_error() {
    assert_eq!(replace_block("no markers\n", "x"), Err(BlockError::Missing));
    let only_start = format!("a\n{START_MARKER}\nb\n");
    assert_eq!(replace_block(&only_start, "x"), Err(BlockError::Missing));
    let only_end = format!("a\n{END_MARKER}\nb\n");
    assert_eq!(replace_block(&only_end, "x"), Err(BlockError::Missing));
}

#[test]
fn doubled_markers_are_an_error() {
    let two_starts = format!("{START_MARKER}a{START_MARKER}b{END_MARKER}");
    assert_eq!(replace_block(&two_starts, "x"), Err(BlockError::Doubled));
    let two_blocks = format!("{START_MARKER}a{END_MARKER}\n{START_MARKER}b{END_MARKER}");
    assert_eq!(replace_block(&two_blocks, "x"), Err(BlockError::Doubled));
}

#[test]
fn misordered_markers_and_marker_bodies_are_errors() {
    let reversed = format!("{END_MARKER}a{START_MARKER}");
    assert_eq!(replace_block(&reversed, "x"), Err(BlockError::Misordered));
    let body = format!("x{END_MARKER}y");
    assert_eq!(
        replace_block(&doc("a"), &body),
        Err(BlockError::BodyHasMarker)
    );
    let body = START_MARKER.to_owned();
    assert_eq!(
        replace_block(&doc("a"), &body),
        Err(BlockError::BodyHasMarker)
    );
}
