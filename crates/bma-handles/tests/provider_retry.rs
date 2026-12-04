#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! A provider read that fails is the answer, and the handle stays for a retry; only a body that
//! is gone or changed forgets it. Its own binary: `file_provider.rs` captures log lines, and a
//! concurrent test there would race tracing's callsite cache.

mod support;

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use bma_handles::{FileProvider, Handles, ObjectRef};
use bma_types::Code;
use serde_json::json;
use support::{NOW, World, call, owner, scope};

#[derive(Default)]
struct Flaky {
    body: Mutex<Vec<u8>>,
    down: AtomicBool,
}

impl FileProvider for Flaky {
    fn put(&self, key: &str, body: &[u8]) -> Result<ObjectRef, Code> {
        *self.body.lock().unwrap() = body.to_vec();
        Ok(ObjectRef {
            bucket: "bucket-a".into(),
            key: key.to_owned(),
            size: body.len() as u64,
        })
    }

    fn get(&self, _object: &ObjectRef, offset: u64, len: u64) -> Result<Vec<u8>, Code> {
        if self.down.load(Ordering::SeqCst) {
            return Err(Code::HostUnreachable);
        }
        let body = self.body.lock().unwrap();
        let start = (offset as usize).min(body.len());
        let end = (start + len as usize).min(body.len());
        Ok(body[start..end].to_vec())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_provider_read_is_the_answer_and_the_handle_stays() {
    let world = World::new();
    let flaky = Arc::new(Flaky::default());
    flaky.down.store(true, Ordering::SeqCst);
    world.store.set_file_provider("p", Some(flaky.clone()));
    let id = world
        .store
        .put_typed(&owner(1, "p"), &vec![b'x'; 9 * 1024 * 1024], None, NOW)
        .unwrap()
        .id;
    let cap = Handles::new(world.store.clone());
    let org = scope(1, &world.state());
    let body = json!({ "handle": id, "project": "p", "mode": "bytes", "len": 4 });
    let failed = call(&cap, &org, "handle.read", body.clone()).await;
    assert_eq!(failed.unwrap_err().code, Code::HostUnreachable);
    flaky.down.store(false, Ordering::SeqCst);
    let read = call(&cap, &org, "handle.read", body).await.unwrap();
    assert_eq!(read["data_b64"], "eHh4eA");
    // A changed object (shorter than stored) forgets the handle.
    flaky.body.lock().unwrap().truncate(10);
    let body = json!({ "handle": id, "project": "p", "mode": "bytes", "offset": 1024 });
    let gone = call(&cap, &org, "handle.read", body.clone()).await;
    assert_eq!(gone.unwrap_err().code, Code::BrokerHandleNotFound);
    flaky.body.lock().unwrap().resize(9 * 1024 * 1024, b'x');
    let still = call(&cap, &org, "handle.read", body).await;
    assert_eq!(still.unwrap_err().code, Code::BrokerHandleNotFound);
}
