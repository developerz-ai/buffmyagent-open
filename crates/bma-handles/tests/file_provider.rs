#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The project file provider seam, against an in-memory provider. The spec's run against MinIO
//! needs `104/28`'s signed URLs and is not here: this fake stands where that provider will.

mod support;

use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};

use bma_exec::HandleSink;
use bma_handles::{FileProvider, Handles, ObjectRef};
use bma_types::Code;
use bytes::Bytes;
use serde_json::{Value, json};
use support::{NOW, World, call, files, owner, scope};

/// A bucket in memory. Each call "signs" a URL carrying a token, as the real one will.
#[derive(Default)]
struct FakeBucket {
    objects: Mutex<HashMap<String, Vec<u8>>>,
    signed: Mutex<Vec<String>>,
}

impl FakeBucket {
    fn sign(&self, method: &str, key: &str) {
        let token = format!("sig{}{}", "-token-", self.signed.lock().unwrap().len());
        let url = format!("https://files.example.com/bucket-a/{key}?{method}&{token}");
        self.signed.lock().unwrap().push(url);
    }
}

impl FileProvider for FakeBucket {
    fn put(&self, key: &str, body: &[u8]) -> Result<ObjectRef, Code> {
        self.sign("PUT", key);
        self.objects
            .lock()
            .unwrap()
            .insert(key.to_owned(), body.to_vec());
        Ok(ObjectRef {
            bucket: "bucket-a".into(),
            key: key.to_owned(),
            size: body.len() as u64,
        })
    }

    fn get(&self, object: &ObjectRef, offset: u64, len: u64) -> Result<Vec<u8>, Code> {
        self.sign("GET", &object.key);
        let objects = self.objects.lock().unwrap();
        let body = objects.get(&object.key).ok_or(Code::BrokerHandleNotFound)?;
        let start = (offset as usize).min(body.len());
        let end = (start + len as usize).min(body.len());
        Ok(body[start..end].to_vec())
    }
}

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_large_result_lands_in_the_bucket_and_reads_back_by_range() {
    let logs = Captured::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let world = World::new();
    let bucket = Arc::new(FakeBucket::default());
    let project = "4b1c2d3e-0000-4000-8000-00000000000a";
    world.store.set_file_provider(project, Some(bucket.clone()));
    let me = owner(1, project);
    let body: String = (0..1_000_000).map(|n| format!("{n:019}\n")).collect();
    assert_eq!(body.len(), 20 * 1000 * 1000);
    let stored = world
        .store
        .put(&me, Bytes::from(body.clone()), NOW)
        .unwrap();

    assert!(
        files(&world.handles_dir()).is_empty(),
        "nothing in the local store"
    );
    assert_eq!(world.store.bytes(), 0);
    let key = format!("{}/{project}/handles/{}", me.org, stored.id);
    assert_eq!(bucket.objects.lock().unwrap()[&key].len(), body.len());
    assert_eq!(
        world.store.created_objects(),
        [ObjectRef {
            bucket: "bucket-a".into(),
            key: key.clone(),
            size: body.len() as u64
        }]
    );

    let range = world
        .store
        .read(&me, &stored.id, 12_345_678, 40, NOW)
        .unwrap();
    assert_eq!(range, body.as_bytes()[12_345_678..12_345_718]);
    let other = owner(2, project);
    assert_eq!(
        world.store.read(&other, &stored.id, 0, 1, NOW).unwrap_err(),
        Code::BrokerHandleNotFound
    );

    let cap = Handles::new(world.store.clone());
    let org = scope(1, &world.state());
    let target = |extra: Value| {
        let mut body = json!({ "handle": stored.id, "project": project });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        body
    };
    let stat = call(&cap, &org, "handle.stat", target(json!({})))
        .await
        .unwrap();
    assert_eq!(stat["kind"], "file");
    assert_eq!(
        stat["object"],
        json!({ "bucket": "bucket-a", "key": key, "size": body.len() })
    );
    let lines = call(
        &cap,
        &org,
        "handle.read",
        target(json!({ "mode": "lines", "start": 999_998 })),
    )
    .await
    .unwrap();
    assert_eq!(
        lines["lines"],
        json!([format!("{:019}", 999_998), format!("{:019}", 999_999)])
    );
    let found = call(
        &cap,
        &org,
        "handle.search",
        target(json!({ "query": "0000000000000777777" })),
    )
    .await
    .unwrap();
    assert_eq!(found["matches"][0]["line"], 777_777);

    let mut answers = String::new();
    for answer in [stat, lines, found] {
        answers.push_str(&Value::Object(answer).to_string());
    }
    let logged = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(
        logged.contains("file provider"),
        "the store logs its writes: {logged}"
    );
    for url in bucket.signed.lock().unwrap().iter() {
        let token = url.rsplit('&').next().unwrap();
        assert!(
            !logged.contains(token) && !answers.contains(token),
            "a signed URL leaked"
        );
        assert!(!logged.contains("https://") && !answers.contains("https://"));
    }
}

#[test]
fn small_results_and_projects_without_a_provider_stay_local() {
    let world = World::new();
    let bucket = Arc::new(FakeBucket::default());
    world.store.set_file_provider("with", Some(bucket.clone()));
    let small = vec![b'x'; 8 * 1024 * 1024];
    let large = vec![b'x'; 9 * 1024 * 1024];
    world
        .store
        .put_typed(&owner(1, "with"), &small, None, NOW)
        .unwrap();
    world
        .store
        .put_typed(&owner(1, "without"), &large, None, NOW)
        .unwrap();
    assert!(bucket.objects.lock().unwrap().is_empty());
    assert_eq!(files(&world.handles_dir()).len(), 2);
    world.store.set_file_provider("with", None);
    world
        .store
        .put_typed(&owner(1, "with"), &large, None, NOW)
        .unwrap();
    assert!(bucket.objects.lock().unwrap().is_empty());
}

#[test]
fn a_provider_refusal_is_the_answer_and_nothing_is_stored() {
    struct Refusing;
    impl FileProvider for Refusing {
        fn put(&self, _key: &str, _body: &[u8]) -> Result<ObjectRef, Code> {
            Err(Code::HostUnreachable)
        }
        fn get(&self, _object: &ObjectRef, _offset: u64, _len: u64) -> Result<Vec<u8>, Code> {
            Err(Code::HostUnreachable)
        }
    }
    let world = World::new();
    world.store.set_file_provider("p", Some(Arc::new(Refusing)));
    let refused = world
        .store
        .put_typed(&owner(1, "p"), &vec![0; 9 * 1024 * 1024], None, NOW);
    assert_eq!(refused.unwrap_err(), Code::HostUnreachable);
    assert!(world.store.created_objects().is_empty());
    assert!(files(&world.handles_dir()).is_empty());
}
