#![allow(clippy::unwrap_used)]

use std::str::FromStr;

use super::*;
use crate::marks::LocalMarks;

const A: &str = "0192f0c0-3333-7000-8000-000000000001";

fn id(text: &str) -> ConnectionId {
    ConnectionId::from_str(text).unwrap()
}

fn hosts(list: &[&str]) -> Vec<String> {
    list.iter().map(|h| (*h).to_owned()).collect()
}

#[test]
fn a_host_is_exact_and_nothing_else() {
    assert_eq!(host("NAS.example.com").unwrap(), "nas.example.com");
    assert_eq!(host("[::1]").unwrap(), "::1");
    for bad in [
        "",
        "a/b",
        "https://x.example.com",
        "*.example.com",
        "a b",
        "x\n",
    ] {
        assert!(matches!(host(bad), Err(WriteError::Invalid)), "{bad:?}");
    }
    let (dir, _seal) = crate::seal::test_dir();
    assert!(matches!(
        add(dir.path(), id(A), &hosts(&["*.example.com"])),
        Err(WriteError::Invalid)
    ));
    assert!(!dir.path().join(LOCAL_FILE).exists());
}

/// A folder that cannot be opened cannot be synced after the rename. It is refused before that: a
/// file with no anchor left there would refuse every later `add`.
#[cfg(unix)]
#[test]
fn a_first_write_that_is_refused_leaves_nothing_in_the_way_of_the_next() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, _seal) = crate::seal::test_dir();
    let rights = |mode| {
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).unwrap();
    };
    rights(0o300);
    let readable = std::fs::File::open(dir.path()).is_ok();
    let first = add(dir.path(), id(A), &[]);
    rights(0o700);
    // Root opens every folder: nothing to refuse there.
    assert_eq!(first.is_ok(), readable);
    assert_eq!(dir.path().join(LOCAL_FILE).exists(), readable);
    assert_eq!(add(dir.path(), id(A), &[]).unwrap(), !readable);
}

#[test]
fn add_list_and_remove_round_trip_with_mode_0600() {
    let (dir, _seal) = crate::seal::test_dir();
    assert!(add(dir.path(), id(A), &[]).unwrap());
    assert!(!add(dir.path(), id(A), &[]).unwrap());
    assert!(add(dir.path(), id(A), &hosts(&["DB.example.com"])).unwrap());
    assert!(!add(dir.path(), id(A), &hosts(&["db.example.com"])).unwrap());
    assert!(set_no_tls(dir.path(), id(A), true).unwrap());
    let marks = LocalMarks::load(dir.path());
    assert!(marks.is_marked(id(A)) && marks.no_tls(id(A)));
    assert!(marks.is_marked_host(id(A), "db.example.com"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(dir.path().join(LOCAL_FILE)).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }
    // A host goes alone; the connection stays marked.
    assert!(remove(dir.path(), id(A), &hosts(&["db.example.com"])).unwrap());
    let marks = LocalMarks::load(dir.path());
    assert!(marks.is_marked(id(A)) && !marks.is_marked_host(id(A), "db.example.com"));
    assert!(remove(dir.path(), id(A), &[]).unwrap());
    let marks = LocalMarks::load(dir.path());
    assert!(!marks.is_marked(id(A)) && !marks.no_tls(id(A)));
    assert!(!remove(dir.path(), id(A), &[]).unwrap());
    // No temporary file is left behind: the file and its (empty) lock file only.
    let mut names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    let expected = [
        "consumed.redb".to_owned(),
        LOCAL_FILE.to_owned(),
        format!("{LOCAL_FILE}.lock"),
    ];
    assert_eq!(names, expected);
}

#[test]
fn no_tls_needs_the_mark_first() {
    let (dir, _seal) = crate::seal::test_dir();
    assert!(matches!(
        set_no_tls(dir.path(), id(A), true),
        Err(WriteError::Invalid)
    ));
    assert!(!dir.path().join(LOCAL_FILE).exists());
}

#[test]
fn an_unreadable_file_is_never_clobbered() {
    let (dir, _seal) = crate::seal::test_dir();
    std::fs::write(dir.path().join(LOCAL_FILE), "not json").unwrap();
    assert!(matches!(
        add(dir.path(), id(A), &[]),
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
    let (dir, _seal) = crate::seal::test_dir();
    let target = dir.path().join("elsewhere.json");
    std::fs::write(&target, r#"{"connections":[]}"#).unwrap();
    std::os::unix::fs::symlink(&target, dir.path().join(LOCAL_FILE)).unwrap();
    assert_eq!(
        LocalMarks::load(dir.path()).loaded(),
        crate::Loaded::Unreadable
    );
    assert!(matches!(
        add(dir.path(), id(A), &[]),
        Err(WriteError::Unreadable)
    ));
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        r#"{"connections":[]}"#
    );
}

#[test]
fn a_host_with_a_port_is_refused_and_ipv6_is_kept() {
    for bad in ["127.0.0.1:5432", "db.example.com:5432", "nas:", ":"] {
        assert!(matches!(host(bad), Err(WriteError::Invalid)), "{bad:?}");
    }
    assert_eq!(host("::1").unwrap(), "::1");
    assert_eq!(host("[FE80::1]").unwrap(), "fe80::1");
    let (dir, _seal) = crate::seal::test_dir();
    assert!(add(dir.path(), id(A), &hosts(&["127.0.0.1:5432"])).is_err());
    assert!(!dir.path().join(LOCAL_FILE).exists());
}

#[test]
fn concurrent_edits_lose_nothing() {
    let (dir, _seal) = crate::seal::test_dir();
    let path = dir.path().to_path_buf();
    let writers: Vec<_> = (0..4)
        .map(|w| {
            let path = path.clone();
            std::thread::spawn(move || {
                for n in 0..25 {
                    let host = format!("h{w}-{n}.example.com");
                    add(&path, id(A), &[host]).unwrap();
                }
            })
        })
        .collect();
    let id_b = ConnectionId::from_str("0192f0c0-3333-7000-8000-000000000002").unwrap();
    let grants: Vec<_> = (0..2)
        .map(|_| {
            let path = path.clone();
            std::thread::spawn(move || {
                for _ in 0..25 {
                    crate::grants::set(&path, id_b, true).unwrap();
                    crate::grants::set(&path, id_b, false).unwrap();
                }
            })
        })
        .collect();
    for writer in writers.into_iter().chain(grants) {
        writer.join().unwrap();
    }
    let marks = LocalMarks::load(dir.path());
    assert_eq!(marks.entries()[0].hosts.len(), 100);
}

/// The anchor follows the file: not one that may still be undone by a power loss.
#[cfg(unix)]
#[test]
fn a_mark_whose_folder_cannot_be_synced_is_not_written() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, _seal) = crate::seal::test_dir();
    let rights = |mode| std::fs::Permissions::from_mode(mode);
    // Files can be made and renamed in it, and it cannot be opened.
    std::fs::set_permissions(dir.path(), rights(0o300)).unwrap();
    let readable = std::fs::File::open(dir.path()).is_ok();
    let added = add(dir.path(), id(A), &[]);
    std::fs::set_permissions(dir.path(), rights(0o700)).unwrap();
    // Root opens every folder: nothing to refuse there.
    assert_eq!(added.is_ok(), readable);
    assert_eq!(LocalMarks::load(dir.path()).is_marked(id(A)), readable);
}
