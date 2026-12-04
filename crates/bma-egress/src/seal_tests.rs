#![allow(clippy::unwrap_used)]

use std::str::FromStr;

use bma_types::ConnectionId;

use super::*;
use crate::{GRANTS_FILE, Grants, LOCAL_FILE, Loaded, LocalMarks};

const A: &str = "0192f0c0-3333-7000-8000-000000000001";

fn id() -> ConnectionId {
    ConnectionId::from_str(A).unwrap()
}

#[test]
fn a_plain_file_written_by_another_process_marks_and_grants_nothing() {
    let (dir, _seal) = test_dir();
    let marks = format!(r#"{{"connections":[{{"id":"{A}","hosts":["192.168.1.1"]}}]}}"#);
    std::fs::write(dir.path().join(LOCAL_FILE), marks).unwrap();
    std::fs::write(
        dir.path().join(GRANTS_FILE),
        format!(r#"{{"connections":["{A}"]}}"#),
    )
    .unwrap();
    let marks = LocalMarks::load(dir.path());
    assert_eq!(marks.loaded(), Loaded::Unreadable);
    assert!(!marks.is_marked(id()));
    let grants = Grants::load(dir.path());
    assert!(grants.unreadable() && !grants.is_on(id()));
    // Never clobbered either: the person sees it and removes it.
    assert!(crate::local::add(dir.path(), id(), &[]).is_err());
}

#[test]
fn an_older_wider_copy_put_back_reads_as_tampered() {
    let (dir, _seal) = test_dir();
    crate::grants::set(dir.path(), id(), true).unwrap();
    let wider = std::fs::read(dir.path().join(GRANTS_FILE)).unwrap();
    crate::grants::set(dir.path(), id(), false).unwrap();
    std::fs::write(dir.path().join(GRANTS_FILE), &wider).unwrap();
    let grants = Grants::load(dir.path());
    assert!(grants.unreadable() && !grants.is_on(id()));
}

#[test]
fn a_file_sealed_without_the_key_reads_as_tampered_even_when_anchored() {
    let (dir, seal) = test_dir();
    let body = format!(r#"{{"connections":["{A}"]}}"#);
    let forged = sealed::seal(&MacKey::new([8; 32]), body.as_bytes());
    std::fs::write(dir.path().join(GRANTS_FILE), &forged).unwrap();
    // Even a process that can write the ledger cannot make up the MAC.
    seal.ledger()
        .set_anchor(GRANTS_FILE, &sha256_hex(&forged))
        .unwrap();
    assert!(!Grants::load(dir.path()).is_on(id()));
    // The real key, the same body: believed.
    write(dir.path(), GRANTS_FILE, body.as_bytes()).unwrap();
    assert!(Grants::load(dir.path()).is_on(id()));
}

#[test]
fn without_a_registered_key_a_file_is_not_believed_and_nothing_is_written() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(read(dir.path(), LOCAL_FILE, 1024), Read::Missing);
    std::fs::write(dir.path().join(LOCAL_FILE), "{}").unwrap();
    assert_eq!(read(dir.path(), LOCAL_FILE, 1024), Read::Tampered);
    std::fs::remove_file(dir.path().join(LOCAL_FILE)).unwrap();
    assert!(crate::local::add(dir.path(), id(), &[]).is_err());
    assert!(!dir.path().join(LOCAL_FILE).exists());
}
