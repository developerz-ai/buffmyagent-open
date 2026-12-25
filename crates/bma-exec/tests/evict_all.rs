//! The kill switch's eviction (`105/14`): `Executor::evict_all` drops every external value the
//! executor cached, so the next call fetches again, and a sibling made by `with_profile` loses
//! it too (they share one cache).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod exec_support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use bma_broker::{Broker, Profile, SecretBytes};
use bma_exec::{AllowAll, Executor, MemoryApprovals, MemoryHandles, Parts, Status};
use bma_resolve::Source;
use bma_types::{Code, ItemId};
use bma_vault::{Content, ExternalRef, ExternalSource, Injection, SecretValue};
use exec_support::{FixedClock, NOW, TestKeyring, bytes, http_request, item_id, sealed_content};
use serde_json::{Value, json};
use support::{broker, reply, single};
use zeroize::Zeroizing;

const TOKEN: &[u8] = b"not-a-real-vendor-token";
const FETCHED: &[u8] = b"not-a-real-fetched-value";

/// A 1Password stand-in that counts its fetches.
#[derive(Default)]
struct CountingSource(AtomicUsize);

impl Source for CountingSource {
    fn endpoints(&self) -> Vec<(String, u16)> {
        vec![("my.1password.com".into(), 443)]
    }

    fn fetch(&self, _: &str, _: &SecretBytes, _: Instant) -> Result<SecretBytes, Code> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(SecretBytes::new(FETCHED.to_vec()))
    }
}

fn sealed(item: ItemId, content: Content, host: &str) -> Value {
    sealed_content(item, 1, content, &[host], Injection::Bearer)
}

/// A call whose bearer is an `op://` value fetched with the adapter item's token.
fn op_request() -> Value {
    let adapter = item_id(0x20);
    let item = item_id(0x21);
    let token = Content::Value(SecretValue::new(Zeroizing::new(TOKEN.to_vec())).unwrap());
    let external = Content::External(ExternalRef {
        source: ExternalSource::Op,
        path: "a/b/c".into(),
        adapter_item: adapter,
    });
    let mut request = http_request("https://api.example.com/v1/me", &[]);
    request["connection"]["secret"] = json!({
        "reference": "op://agents/example/credential", "item": item.to_string(),
        "fallback": [], "revoked": false, "expires_at": null
    });
    request["items"] = json!([
        sealed(adapter, token, "my.1password.com"),
        sealed(item, external, "api.example.com"),
    ]);
    request
}

fn executor(broker: Broker, source: Arc<CountingSource>) -> Executor {
    Executor::new(Parts {
        broker,
        keyring: Arc::new(TestKeyring),
        op: Some(source),
        bw: None,
        clock: Arc::new(FixedClock(NOW)),
        handles: Arc::new(MemoryHandles::new()),
        gate: Arc::new(AllowAll),
        approvals: Arc::new(MemoryApprovals::default()),
        replica: "replica-a".into(),
    })
}

async fn run(exec: &Executor) -> bma_exec::ExecResult {
    exec.run_json(&bytes(&op_request())).await
}

#[tokio::test]
async fn evict_all_drops_every_cached_value_for_the_executor_and_its_sibling() {
    let ok = Arc::new(|_: &support::Recorded| reply(200, &[], b"ok")) as support::Handler;
    let (net, pki, _server) = single(ok).await;
    let source = Arc::new(CountingSource::default());
    let exec = executor(broker(&net, &pki), Arc::clone(&source));
    let sibling = exec.with_profile(Profile::Cloud { deny: Vec::new() });
    let first = run(&exec).await;
    assert_eq!(first.status, Status::Ok, "{first:?}");
    assert_eq!(run(&sibling).await.status, Status::Ok);
    assert_eq!(
        source.0.load(Ordering::SeqCst),
        1,
        "the second call is cached"
    );

    exec.evict_all();
    assert_eq!(run(&sibling).await.status, Status::Ok);
    assert_eq!(
        source.0.load(Ordering::SeqCst),
        2,
        "the kill emptied the shared cache"
    );
}
