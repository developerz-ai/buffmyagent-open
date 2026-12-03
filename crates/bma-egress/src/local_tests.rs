#![allow(clippy::unwrap_used)]

use std::str::FromStr;

use super::*;
use crate::marks::LocalMarks;

const A: &str = "0192f0c0-3333-7000-8000-000000000001";

fn id(text: &str) -> ConnectionId {
    ConnectionId::from_str(text).unwrap()
}

#[test]
fn a_mark_is_a_connection_or_an_exact_host_and_nothing_else() {
    assert_eq!(Mark::from_str(A).unwrap(), Mark::Connection(id(A)));
    assert_eq!(
        Mark::from_str("NAS.example.com").unwrap(),
        Mark::Host("nas.example.com".into())
    );
    for bad in [
        "",
        "a/b",
        "https://x.example.com",
        "*.example.com",
        "a b",
        "x\n",
    ] {
        assert!(
            matches!(Mark::from_str(bad), Err(WriteError::Invalid)),
            "{bad:?}"
        );
    }
}

#[test]
fn add_list_and_remove_round_trip_with_mode_0600() {
    let dir = tempfile::tempdir().unwrap();
    assert!(add(dir.path(), &Mark::Connection(id(A))).unwrap());
    assert!(!add(dir.path(), &Mark::Connection(id(A))).unwrap());
    assert!(add(dir.path(), &Mark::Host("db.example.com".into())).unwrap());
    assert!(set_no_tls(dir.path(), id(A), true).unwrap());
    let marks = LocalMarks::load(dir.path());
    assert!(marks.is_marked(id(A)) && marks.no_tls(id(A)));
    assert!(marks.is_marked_host("db.example.com"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(dir.path().join(LOCAL_FILE)).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }
    assert!(remove(dir.path(), &Mark::Connection(id(A))).unwrap());
    let marks = LocalMarks::load(dir.path());
    assert!(!marks.is_marked(id(A)) && !marks.no_tls(id(A)));
    assert!(!remove(dir.path(), &Mark::Connection(id(A))).unwrap());
    // No temporary file is left behind.
    let names: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
    assert_eq!(names.len(), 1);
}

#[test]
fn no_tls_needs_the_mark_first() {
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(
        set_no_tls(dir.path(), id(A), true),
        Err(WriteError::Invalid)
    ));
    assert!(!dir.path().join(LOCAL_FILE).exists());
}

#[test]
fn an_unreadable_file_is_never_clobbered() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(LOCAL_FILE), "not json").unwrap();
    assert!(matches!(
        add(dir.path(), &Mark::Connection(id(A))),
        Err(WriteError::Unreadable)
    ));
    assert_eq!(
        std::fs::read(dir.path().join(LOCAL_FILE)).unwrap(),
        b"not json"
    );
}

#[cfg(unix)]
#[test]
fn a_symlink_in_its_place_is_unreadable_and_its_target_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("elsewhere.json");
    std::fs::write(&target, r#"{"connections":[]}"#).unwrap();
    std::os::unix::fs::symlink(&target, dir.path().join(LOCAL_FILE)).unwrap();
    assert_eq!(
        LocalMarks::load(dir.path()).loaded(),
        crate::Loaded::Unreadable
    );
    assert!(matches!(
        add(dir.path(), &Mark::Connection(id(A))),
        Err(WriteError::Unreadable)
    ));
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        r#"{"connections":[]}"#
    );
}
