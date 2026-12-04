//! Every method of the file-backed fake, one instance at a time.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bma_keysvc::fake::{FakeKeyService, Op};
use bma_keysvc::{
    Clock, DeleteIf, Fetched, Generation, KeyError, KeyService, ObjectName, Precondition,
};

fn name(text: &str) -> ObjectName {
    ObjectName::new(text).unwrap()
}

/// A clock a test moves by hand.
fn manual(start: u64) -> (Clock, Arc<AtomicU64>) {
    let now = Arc::new(AtomicU64::new(start));
    let read = now.clone();
    (Arc::new(move || read.load(Ordering::SeqCst)), now)
}

fn open(dir: &tempfile::TempDir) -> (FakeKeyService, Arc<AtomicU64>) {
    let (clock, now) = manual(1_000);
    (FakeKeyService::open(dir.path(), clock).unwrap(), now)
}

#[test]
fn wrap_and_unwrap_bind_the_additional_data() {
    let dir = tempfile::tempdir().unwrap();
    let (keys, _) = open(&dir);
    let wrapped = keys.wrap(b"org key bytes", b"{\"org\":\"a\"}").unwrap();
    assert!(!wrapped.bytes.windows(13).any(|w| w == b"org key bytes"));
    let opened = keys.unwrap(&wrapped, b"{\"org\":\"a\"}").unwrap();
    assert_eq!(&opened[..], b"org key bytes");
    assert_eq!(
        keys.unwrap(&wrapped, b"{\"org\":\"b\"}"),
        Err(KeyError::Invalid)
    );
    let mut tampered = wrapped.clone();
    tampered.bytes[20] ^= 1;
    assert_eq!(
        keys.unwrap(&tampered, b"{\"org\":\"a\"}"),
        Err(KeyError::Invalid)
    );
    let mut short = wrapped.clone();
    short.bytes.truncate(5);
    assert_eq!(
        keys.unwrap(&short, b"{\"org\":\"a\"}"),
        Err(KeyError::Invalid)
    );
}

#[test]
fn rotation_keeps_old_wraps_readable() {
    let dir = tempfile::tempdir().unwrap();
    let (keys, _) = open(&dir);
    let first = keys.current_root().unwrap();
    let old = keys.wrap(b"v1", b"aad").unwrap();
    assert_eq!(old.root_version, first);
    let second = keys.rotate_root().unwrap();
    assert!(second > first);
    assert_eq!(keys.current_root().unwrap(), second);
    let new = keys.wrap(b"v2", b"aad").unwrap();
    assert_eq!(new.root_version, second);
    assert_eq!(&keys.unwrap(&old, b"aad").unwrap()[..], b"v1");
    assert_eq!(&keys.unwrap(&new, b"aad").unwrap()[..], b"v2");
    // A version that names another root does not open.
    let mut relabelled = old.clone();
    relabelled.root_version = second;
    assert_eq!(keys.unwrap(&relabelled, b"aad"), Err(KeyError::Invalid));
    let mut unknown = old;
    unknown.root_version.0 = 99;
    assert_eq!(keys.unwrap(&unknown, b"aad"), Err(KeyError::Invalid));
    // Reopening keeps every version.
    let (again, _) = open(&dir);
    assert_eq!(again.current_root().unwrap(), second);
}

#[test]
fn put_honours_each_precondition() {
    let dir = tempfile::tempdir().unwrap();
    let (keys, now) = open(&dir);
    let n = name("active/org/secret");
    let g1 = keys.put(&n, b"one", Precondition::CreateOnly).unwrap();
    assert_eq!(
        keys.put(&n, b"x", Precondition::CreateOnly),
        Err(KeyError::Conflict)
    );
    now.store(2_000, Ordering::SeqCst);
    let g2 = keys.put(&n, b"two", Precondition::Matches(g1)).unwrap();
    assert!(g2 > g1);
    assert_eq!(
        keys.put(&n, b"x", Precondition::Matches(g1)),
        Err(KeyError::Conflict)
    );
    let g3 = keys.put(&n, b"three", Precondition::Any).unwrap();
    assert!(g3 > g2);
    let object = keys.get(&n).unwrap().unwrap();
    assert_eq!(
        (
            object.bytes.as_slice(),
            object.generation,
            object.created_at
        ),
        (&b"three"[..], g3, 2_000)
    );
    let missing = name("active/org/other");
    assert_eq!(
        keys.put(&missing, b"x", Precondition::Matches(g3)),
        Err(KeyError::Conflict)
    );
    assert_eq!(keys.get(&missing).unwrap(), None);
}

#[test]
fn conditional_reads_answer_each_case() {
    let dir = tempfile::tempdir().unwrap();
    let (keys, _) = open(&dir);
    let n = name("active/o/s");
    assert_eq!(
        keys.get_if_changed(&n, Generation(1)).unwrap(),
        Fetched::Missing
    );
    let g = keys.put(&n, b"p", Precondition::CreateOnly).unwrap();
    assert_eq!(keys.get_if_changed(&n, g).unwrap(), Fetched::Unchanged);
    match keys.get_if_changed(&n, Generation(g.0 + 100)).unwrap() {
        Fetched::Changed(object) => {
            assert_eq!((object.bytes, object.generation), (b"p".to_vec(), g))
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn list_and_delete() {
    let dir = tempfile::tempdir().unwrap();
    let (keys, _) = open(&dir);
    for text in [
        "dk/a/s/1/x",
        "dk/a/s/2/y",
        "dk/ab/s/1/z",
        "dk/a",
        "orgkeys/a",
    ] {
        keys.put(&name(text), b"k", Precondition::CreateOnly)
            .unwrap();
    }
    let names = |prefix: &str| -> Vec<String> {
        keys.list(prefix)
            .unwrap()
            .into_iter()
            .map(|l| l.name.to_string())
            .collect()
    };
    assert_eq!(names("dk/a/"), ["dk/a/s/1/x", "dk/a/s/2/y"]);
    assert_eq!(
        names("dk/a"),
        ["dk/a", "dk/a/s/1/x", "dk/a/s/2/y", "dk/ab/s/1/z"]
    );
    assert_eq!(names("none/"), [""; 0]);
    assert_eq!(names("").len(), 5);
    let listed = keys.list("orgkeys/").unwrap();
    assert_eq!(listed[0].created_at, 1_000);
    keys.delete(&name("dk/a/s/1/x"), DeleteIf::Any).unwrap();
    keys.delete(&name("dk/a/s/1/x"), DeleteIf::Any).unwrap();
    assert_eq!(names("dk/a/"), ["dk/a/s/2/y"]);
    assert_eq!(keys.get(&name("dk/a/s/1/x")).unwrap(), None);
    // A deleted name can be created again, with a new generation.
    let again = keys
        .put(&name("dk/a/s/1/x"), b"k", Precondition::CreateOnly)
        .unwrap();
    assert!(again > listed[0].generation);
}

#[test]
fn hooks_count_calls_and_inject_failures() {
    let dir = tempfile::tempdir().unwrap();
    let (keys, _) = open(&dir);
    let wrapped = keys.wrap(b"k", b"{\"org\":\"x\"}").unwrap();
    for _ in 0..3 {
        keys.unwrap(&wrapped, b"{\"org\":\"x\"}").unwrap();
    }
    let _ = keys.unwrap(&wrapped, b"{\"org\":\"y\"}");
    assert_eq!(keys.count(Op::Unwrap, "{\"org\":\"x\""), 3);
    assert_eq!(keys.count(Op::Unwrap, ""), 4);
    keys.get(&name("orgkeys/x")).unwrap();
    assert_eq!(keys.count(Op::Get, "orgkeys/x"), 1);
    assert_eq!(keys.count(Op::Get, "orgkeys/y"), 0);

    keys.fail_next(Op::Put, KeyError::Denied);
    let n = name("a/b");
    assert_eq!(keys.put(&n, b"1", Precondition::Any), Err(KeyError::Denied));
    assert_eq!(keys.get(&n).unwrap(), None, "a failed call writes nothing");
    keys.put(&n, b"1", Precondition::Any).unwrap();

    keys.fail_after(1);
    keys.put(&name("a/c"), b"1", Precondition::Any).unwrap();
    assert_eq!(keys.delete(&n, DeleteIf::Any), Err(KeyError::Unavailable));
    assert_eq!(keys.ready(), Err(KeyError::Unavailable));
    keys.heal();
    assert!(
        keys.get(&n).unwrap().is_some(),
        "the crashed delete did nothing"
    );
    keys.ready().unwrap();
    keys.reset_counts();
    assert_eq!(keys.count(Op::Get, ""), 0);
}

#[test]
fn files_are_private_and_hold_no_plaintext() {
    let dir = tempfile::tempdir().unwrap();
    let (keys, _) = open(&dir);
    let wrapped = keys.wrap(b"canary-plaintext", b"aad").unwrap();
    keys.put(&name("orgkeys/o"), &wrapped.bytes, Precondition::CreateOnly)
        .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.path().join("root/1"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let mut files = Vec::new();
    let mut stack = vec![dir.path().to_owned()];
    while let Some(path) = stack.pop() {
        for entry in std::fs::read_dir(path).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path)
            } else {
                files.push(path)
            }
        }
    }
    for file in files {
        let bytes = std::fs::read(&file).unwrap();
        assert!(
            !bytes.windows(16).any(|w| w == b"canary-plaintext"),
            "{}",
            file.display()
        );
    }
}
