//! The Google adapter's deletes and listings: a delete pinned to a generation, a listing read
//! page by page, and a name in the bucket that is not ours skipped and counted.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use bma_keysvc::{DeleteIf, KeyError, KeyService, ObjectName, Precondition};
use support::{Local, service};

fn name(text: &str) -> ObjectName {
    ObjectName::new(text).unwrap()
}

fn listings(local: &Local) -> Vec<String> {
    local
        .google
        .seen()
        .iter()
        .filter(|s| s.target.starts_with("/storage/v1/b/bucket/o?"))
        .map(|s| s.target.clone())
        .collect()
}

#[test]
fn list_reads_every_page_and_list_page_one() {
    let dir = tempfile::tempdir().unwrap();
    let local = Local::new();
    let (keys, _) = service(dir.path(), local.clone());
    for text in ["dk/a/1", "dk/a/2", "dk/a/3", "dk/a/4", "dk/a/5", "dk/b/1"] {
        keys.put(&name(text), b"k", Precondition::CreateOnly)
            .unwrap();
    }
    let listed = keys.list("dk/a/").unwrap();
    let names: Vec<&str> = listed.iter().map(|l| l.name.as_str()).collect();
    assert_eq!(names, ["dk/a/1", "dk/a/2", "dk/a/3", "dk/a/4", "dk/a/5"]);
    assert!(listed.iter().all(|l| l.created_at == 1_795_428_672));
    let first = "/storage/v1/b/bucket/o?prefix=env%2Fdk%2Fa%2F&maxResults=1000";
    assert_eq!(
        listings(&local),
        [
            first.to_owned(),
            format!("{first}&pageToken=env%2Fdk%2Fa%2F2"),
            format!("{first}&pageToken=env%2Fdk%2Fa%2F4"),
        ]
    );

    let page = keys.list_page("dk/a/", None, 1).unwrap();
    assert_eq!(page.items.len(), 1);
    let next = page.next.unwrap();
    let rest = keys.list_page("dk/a/", Some(&next), 2).unwrap();
    let names: Vec<&str> = rest.items.iter().map(|l| l.name.as_str()).collect();
    assert_eq!(names, ["dk/a/2", "dk/a/3"]);
    for max in [0, 1001] {
        assert_eq!(keys.list_page("dk/a/", None, max), Err(KeyError::Invalid));
    }
}

#[test]
fn a_name_that_is_not_ours_is_skipped_and_counted() {
    let dir = tempfile::tempdir().unwrap();
    let local = Local::new();
    let (keys, _) = service(dir.path(), local.clone());
    keys.put(&name("dk/a/1"), b"k", Precondition::CreateOnly)
        .unwrap();
    {
        let mut google = local.google.0.lock().unwrap();
        // A console "folder" placeholder, a name with a space, one outside the object prefix.
        for foreign in ["env/dk/", "env/dk/a/bad name", "env/dk/a//x"] {
            google.objects.insert(foreign.into(), (1, Vec::new()));
        }
        google.page_size = 10;
    }
    let page = keys.list_page("dk/", None, 1000).unwrap();
    let names: Vec<&str> = page.items.iter().map(|l| l.name.as_str()).collect();
    assert_eq!((names, page.skipped), (vec!["dk/a/1"], 3));
    assert_eq!(keys.list("dk/").unwrap().len(), 1);
}

#[test]
fn a_delete_pinned_to_a_generation_spares_a_newer_write() {
    let dir = tempfile::tempdir().unwrap();
    let local = Local::new();
    let (keys, _) = service(dir.path(), local.clone());
    let n = name("dk/a/1");
    let old = keys.put(&n, b"k", Precondition::CreateOnly).unwrap();
    let new = keys.put(&n, b"k2", Precondition::Matches(old)).unwrap();
    assert_eq!(
        keys.delete(&n, DeleteIf::Matches(old)),
        Err(KeyError::Conflict)
    );
    let refused = local.google.seen().pop().unwrap();
    assert_eq!(refused.method, "DELETE");
    assert_eq!(
        refused.target,
        format!(
            "/storage/v1/b/bucket/o/env%2Fdk%2Fa%2F1?ifGenerationMatch={}",
            old.0
        )
    );
    assert_eq!(keys.get(&n).unwrap().unwrap().generation, new);
    keys.delete(&n, DeleteIf::Matches(new)).unwrap();
    assert_eq!(keys.get(&n).unwrap(), None);
    // Gone already: a delete of any kind succeeds.
    keys.delete(&n, DeleteIf::Matches(new)).unwrap();
    keys.delete(&n, DeleteIf::Any).unwrap();
    assert_eq!(
        local.google.seen().pop().unwrap().target,
        "/storage/v1/b/bucket/o/env%2Fdk%2Fa%2F1"
    );
    local.script("storage.googleapis.com", 503, "{}");
    assert_eq!(keys.delete(&n, DeleteIf::Any), Err(KeyError::Unavailable));
}
