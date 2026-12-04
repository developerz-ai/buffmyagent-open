#![allow(clippy::unwrap_used)]

use std::str::FromStr;

use super::*;

const A: &str = "0192f0c0-3333-7000-8000-000000000001";
const B: &str = "0192f0c0-3333-7000-8000-000000000002";

fn id(text: &str) -> ConnectionId {
    ConnectionId::from_str(text).unwrap()
}

/// `text` sealed and anchored as the person's file: what is checked is its shape.
fn with(text: &str) -> (tempfile::TempDir, LocalMarks) {
    let (dir, seal) = crate::seal::test_dir();
    crate::seal::write(dir.path(), LOCAL_FILE, text.as_bytes()).unwrap();
    let marks = LocalMarks::load(dir.path());
    drop(seal);
    (dir, marks)
}

fn rows(hosts: &[&str]) -> Vec<String> {
    hosts.iter().map(|h| (*h).to_owned()).collect()
}

#[test]
fn a_missing_file_marks_nothing() {
    let (dir, _seal) = crate::seal::test_dir();
    let marks = LocalMarks::load(dir.path());
    assert_eq!(marks.loaded(), Loaded::Missing);
    assert!(!marks.is_marked(id(A)));
}

#[test]
fn a_valid_file_marks_exactly_what_it_names() {
    let (_dir, marks) = with(&format!(
        r#"{{"connections":[{{"id":"{A}","hosts":["DB.example.com"]}}]}}"#
    ));
    assert_eq!(marks.loaded(), Loaded::Ok);
    assert!(marks.is_marked(id(A)));
    assert!(!marks.is_marked(id(B)));
    assert!(marks.is_marked_host(id(A), "db.example.com"));
    // A host is marked for its connection only.
    assert!(!marks.is_marked_host(id(B), "db.example.com"));
    assert_eq!(marks.count(), 1);
}

#[test]
fn a_private_dial_needs_the_dial_host_and_every_row_host_marked() {
    let (_dir, marks) = with(&format!(
        r#"{{"connections":[{{"id":"{A}","hosts":["nas.example.com","10.0.0.5"]}},{{"id":"{B}"}}]}}"#
    ));
    let nas = rows(&["nas.example.com"]);
    assert!(marks.admits_private(id(A), "NAS.example.com", &nas));
    assert!(marks.admits_private(id(A), "10.0.0.5", &rows(&["10.0.0.5"])));
    // The attacks: the router, a host of the row that is not marked, an empty row (the resolver
    // compares nothing then), a pattern, another connection's mark, a mark with no hosts.
    assert!(!marks.admits_private(id(A), "192.168.1.1", &nas));
    assert!(!marks.admits_private(id(A), "192.168.1.1", &rows(&["192.168.1.1"])));
    assert!(!marks.admits_private(
        id(A),
        "nas.example.com",
        &rows(&["nas.example.com", "192.168.1.1"])
    ));
    assert!(!marks.admits_private(id(A), "nas.example.com", &[]));
    assert!(!marks.admits_private(id(A), "nas.example.com", &rows(&["*.example.com"])));
    assert!(!marks.admits_private(id(B), "nas.example.com", &nas));
    assert!(marks.is_marked(id(B)));
    assert!(marks.lends_local(id(A)) && !marks.lends_local(id(B)));
    let entries = marks.entries();
    assert_eq!(entries.len(), 2);
    assert!(
        entries
            .iter()
            .any(|e| e.connection == id(B) && e.hosts.is_empty())
    );
}

#[test]
fn anything_unexpected_marks_nothing_and_says_so() {
    for text in [
        "not json",
        &format!(r#"{{"connections":[{{"id":"{A}"}}],"extra":true}}"#),
        r#"{"connections":[{"id":"not-a-uuid"}]}"#,
        &format!(r#"{{"connections":[{{"id":"{A}","hosts":["a/b"]}}]}}"#),
        &format!(r#"{{"connections":[{{"id":"{A}","hosts":["*.example.com"]}}]}}"#),
        &format!(r#"{{"connections":[{{"id":"{A}","port":1}}]}}"#),
        // Twice the same connection: which hosts count must not depend on the order.
        &format!(r#"{{"connections":[{{"id":"{A}"}},{{"id":"{A}","hosts":["x"]}}]}}"#),
        // The shape before hosts were kept per connection.
        &format!(r#"{{"connections":["{A}"],"hosts":["nas.example.com"]}}"#),
        "[]",
    ] {
        let (_dir, marks) = with(text);
        assert_eq!(marks.loaded(), Loaded::Unreadable, "{text}");
        assert!(!marks.is_marked(id(A)), "{text}");
    }
}

#[test]
fn a_directory_in_its_place_is_unreadable() {
    let (dir, _seal) = crate::seal::test_dir();
    std::fs::create_dir(dir.path().join(LOCAL_FILE)).unwrap();
    assert_eq!(LocalMarks::load(dir.path()).loaded(), Loaded::Unreadable);
}
