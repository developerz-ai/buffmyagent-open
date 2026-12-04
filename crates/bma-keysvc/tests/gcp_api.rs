//! The Google adapter's requests and how it reads the answers: KMS wrap and unwrap, every
//! storage precondition, conditional reads, paging, and the status table.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bma_keysvc::gcp::failure;
use bma_keysvc::{Fetched, Generation, KeyError, KeyService, ObjectName, Precondition, smoke};
use support::{KEY, Local, service};

fn name(text: &str) -> ObjectName {
    ObjectName::new(text).unwrap()
}

#[test]
fn wrap_names_the_key_version_and_binds_the_additional_data() {
    let dir = tempfile::tempdir().unwrap();
    let local = Local::new();
    let (keys, _) = service(dir.path(), local.clone());
    let wrapped = keys.wrap(b"org-key", b"{\"org\":\"a\"}").unwrap();
    assert_eq!(wrapped.root_version.0, 3);
    let encrypt = local.google.seen().pop().unwrap();
    assert_eq!(encrypt.target, format!("/v1/{KEY}:encrypt"));
    let body = encrypt.json();
    assert_eq!(body["plaintext"], STANDARD.encode("org-key"));
    assert_eq!(
        body["additionalAuthenticatedData"],
        STANDARD.encode("{\"org\":\"a\"}")
    );
    assert_eq!(
        &keys.unwrap(&wrapped, b"{\"org\":\"a\"}").unwrap()[..],
        b"org-key"
    );
    assert_eq!(
        local.google.seen().pop().unwrap().target,
        format!("/v1/{KEY}:decrypt")
    );
    assert_eq!(
        keys.unwrap(&wrapped, b"{\"org\":\"b\"}"),
        Err(KeyError::Invalid)
    );
    // After a rotation new wraps name the new version and old ones still open.
    local.google.0.lock().unwrap().primary = 4;
    assert_eq!(keys.current_root().unwrap().0, 4);
    assert_eq!(
        &keys.unwrap(&wrapped, b"{\"org\":\"a\"}").unwrap()[..],
        b"org-key"
    );
}

#[test]
fn a_version_of_another_key_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let local = Local::new();
    let (keys, _) = service(dir.path(), local.clone());
    keys.ready().unwrap();
    for name in [
        "projects/p/locations/l/keyRings/r/cryptoKeys/other/cryptoKeyVersions/1",
        &format!("{KEY}/cryptoKeyVersions/x"),
        KEY,
    ] {
        let body = format!("{{\"name\":\"{name}\",\"ciphertext\":\"AAAA\"}}");
        local.script("cloudkms.googleapis.com", 200, &body);
        assert_eq!(
            keys.wrap(b"k", b"a").map(drop),
            Err(KeyError::Invalid),
            "{name}"
        );
    }
}

#[test]
fn statuses_map_to_errors() {
    let table = [
        (400, KeyError::Invalid),
        (403, KeyError::Denied),
        (404, KeyError::Invalid),
        (408, KeyError::Unavailable),
        (409, KeyError::Conflict),
        (412, KeyError::Conflict),
        (429, KeyError::Unavailable),
        (500, KeyError::Unavailable),
        (502, KeyError::Unavailable),
        (503, KeyError::Unavailable),
    ];
    for (status, want) in table {
        assert_eq!(failure(status), want, "{status}");
        let dir = tempfile::tempdir().unwrap();
        let local = Local::new();
        let (keys, _) = service(dir.path(), local.clone());
        keys.ready().unwrap();
        local.script("cloudkms.googleapis.com", status, "{}");
        assert_eq!(keys.wrap(b"k", b"a").map(drop), Err(want), "kms {status}");
        local.script("storage.googleapis.com", status, "{}");
        let put = keys.put(&name("a/b"), b"x", Precondition::Any);
        assert_eq!(put, Err(want), "storage {status}");
    }
}

#[test]
fn put_sends_each_precondition() {
    let dir = tempfile::tempdir().unwrap();
    let local = Local::new();
    let (keys, _) = service(dir.path(), local.clone());
    let n = name("active/org/secret");
    let g1 = keys
        .put(&n, b"\x00\x01raw\xff", Precondition::CreateOnly)
        .unwrap();
    let upload = local.google.seen().pop().unwrap();
    assert_eq!(upload.method, "POST");
    assert_eq!(
        upload.target,
        "/upload/storage/v1/b/bucket/o?uploadType=media&name=env%2Factive%2Forg%2Fsecret&ifGenerationMatch=0"
    );
    assert_eq!(
        upload.content_type.as_deref(),
        Some("application/octet-stream")
    );
    assert_eq!(upload.body, b"\x00\x01raw\xff");
    assert_eq!(
        keys.put(&n, b"x", Precondition::CreateOnly),
        Err(KeyError::Conflict)
    );
    let g2 = keys.put(&n, b"two", Precondition::Matches(g1)).unwrap();
    assert!(
        local
            .google
            .seen()
            .pop()
            .unwrap()
            .target
            .ends_with(&format!("&ifGenerationMatch={}", g1.0))
    );
    assert_eq!(
        keys.put(&n, b"x", Precondition::Matches(g1)),
        Err(KeyError::Conflict)
    );
    keys.put(&n, b"three", Precondition::Any).unwrap();
    assert!(
        !local
            .google
            .seen()
            .pop()
            .unwrap()
            .target
            .contains("ifGeneration")
    );
    assert!(g2 > g1);
}

#[test]
fn reads_pin_the_media_to_the_metadata_generation() {
    let dir = tempfile::tempdir().unwrap();
    let local = Local::new();
    let (keys, _) = service(dir.path(), local.clone());
    let n = name("dk/o/s/1/id");
    assert_eq!(keys.get(&n).unwrap(), None);
    let g = keys.put(&n, b"wrapped", Precondition::CreateOnly).unwrap();
    let object = keys.get(&n).unwrap().unwrap();
    assert_eq!(
        (
            object.bytes.as_slice(),
            object.generation,
            object.created_at
        ),
        (&b"wrapped"[..], g, 1_795_428_672)
    );
    let seen = local.google.seen();
    let targets: Vec<&str> = seen[seen.len() - 2..]
        .iter()
        .map(|s| s.target.as_str())
        .collect();
    let path = "/storage/v1/b/bucket/o/env%2Fdk%2Fo%2Fs%2F1%2Fid";
    assert_eq!(
        targets,
        [
            path.to_owned(),
            format!("{path}?alt=media&ifGenerationMatch={}", g.0)
        ]
    );

    assert_eq!(keys.get_if_changed(&n, g).unwrap(), Fetched::Unchanged);
    assert_eq!(
        local.google.seen().pop().unwrap().target,
        format!("{path}?ifGenerationNotMatch={}", g.0)
    );
    match keys.get_if_changed(&n, Generation(1)).unwrap() {
        Fetched::Changed(object) => assert_eq!(object.generation, g),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        keys.get_if_changed(&name("dk/o/none"), g).unwrap(),
        Fetched::Missing
    );
}

#[test]
fn a_read_that_races_a_write_reads_again() {
    let dir = tempfile::tempdir().unwrap();
    let local = Local::new();
    let (keys, _) = service(dir.path(), local.clone());
    let n = name("active/o/s");
    keys.put(&n, b"v", Precondition::CreateOnly).unwrap();
    let meta = "{\"name\":\"env/active/o/s\",\"generation\":\"5\",\"timeCreated\":\"2026-11-23T10:11:12Z\"}";
    local.script("storage.googleapis.com", 200, meta);
    local.script("storage.googleapis.com", 412, "{}");
    let object = keys.get(&n).unwrap().unwrap();
    assert_eq!(object.bytes, b"v");
    for _ in 0..3 {
        local.script("storage.googleapis.com", 200, meta);
        local.script("storage.googleapis.com", 412, "{}");
    }
    assert_eq!(
        keys.get(&n),
        Err(KeyError::Unavailable),
        "a read that never settles gives up"
    );
    local.script("storage.googleapis.com", 200, "{\"generation\":\"x\"}");
    assert_eq!(keys.get(&n), Err(KeyError::Invalid));
}

#[test]
fn delete_is_idempotent_and_list_pages() {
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
    let pages: Vec<String> = local
        .google
        .seen()
        .iter()
        .filter(|s| s.target.starts_with("/storage/v1/b/bucket/o?"))
        .map(|s| s.target.clone())
        .collect();
    assert_eq!(
        pages,
        [
            "/storage/v1/b/bucket/o?prefix=env%2Fdk%2Fa%2F".to_owned(),
            "/storage/v1/b/bucket/o?prefix=env%2Fdk%2Fa%2F&pageToken=env%2Fdk%2Fa%2F2".to_owned(),
            "/storage/v1/b/bucket/o?prefix=env%2Fdk%2Fa%2F&pageToken=env%2Fdk%2Fa%2F4".to_owned(),
        ]
    );
    keys.delete(&name("dk/a/1")).unwrap();
    assert_eq!(local.google.seen().pop().unwrap().method, "DELETE");
    keys.delete(&name("dk/a/1")).unwrap();
    local.script("storage.googleapis.com", 503, "{}");
    assert_eq!(keys.delete(&name("dk/a/2")), Err(KeyError::Unavailable));
    // A name in the bucket that is not ours is refused, not skipped.
    local
        .google
        .0
        .lock()
        .unwrap()
        .objects
        .insert("env/dk/a/bad name".into(), (1, Vec::new()));
    assert_eq!(keys.list("dk/a/"), Err(KeyError::Invalid));
}

#[test]
fn smoke_passes_through_the_adapter() {
    let dir = tempfile::tempdir().unwrap();
    let local = Local::new();
    let (keys, _) = service(dir.path(), local.clone());
    let report = smoke(&keys, "smoke/abc/").unwrap();
    assert!(report.passed(), "{report:?}");
    assert_eq!(report.root.map(|r| r.0), Some(3));
    assert!(local.google.0.lock().unwrap().objects.is_empty());
}
