#![allow(clippy::unwrap_used)]

use std::str::FromStr;

use super::*;

const A: &str = "0192f0c0-3333-7000-8000-000000000001";
const B: &str = "0192f0c0-3333-7000-8000-000000000002";

fn id(text: &str) -> ConnectionId {
    ConnectionId::from_str(text).unwrap()
}

fn with(text: &str) -> (tempfile::TempDir, LocalMarks) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(LOCAL_FILE), text).unwrap();
    let marks = LocalMarks::load(dir.path());
    (dir, marks)
}

#[test]
fn a_missing_file_marks_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let marks = LocalMarks::load(dir.path());
    assert_eq!(marks.loaded(), Loaded::Missing);
    assert!(!marks.is_marked(id(A)));
}

#[test]
fn a_valid_file_marks_exactly_what_it_names() {
    let (_dir, marks) = with(&format!(
        r#"{{"connections":["{A}"],"hosts":["DB.example.com"]}}"#
    ));
    assert_eq!(marks.loaded(), Loaded::Ok);
    assert!(marks.is_marked(id(A)));
    assert!(!marks.is_marked(id(B)));
    assert!(marks.is_marked_host("db.example.com"));
    assert_eq!(marks.count(), 1);
}

#[test]
fn anything_unexpected_marks_nothing_and_says_so() {
    for text in [
        "not json",
        &format!(r#"{{"connections":["{A}"],"extra":true}}"#),
        r#"{"connections":["not-a-uuid"]}"#,
        &format!(r#"{{"connections":["{A}"],"hosts":["a/b"]}}"#),
        "[]",
    ] {
        let (_dir, marks) = with(text);
        assert_eq!(marks.loaded(), Loaded::Unreadable, "{text}");
        assert!(!marks.is_marked(id(A)), "{text}");
    }
}

#[test]
fn a_directory_in_its_place_is_unreadable() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(LOCAL_FILE)).unwrap();
    assert_eq!(LocalMarks::load(dir.path()).loaded(), Loaded::Unreadable);
}
