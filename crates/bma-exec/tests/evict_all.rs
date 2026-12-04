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

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_broker::{Broker, Profile, SecretBytes};
use bma_exec::{AllowAll, Executor, MemoryApprovals, MemoryHandles, Parts, Status};
use bma_resolve::Source;
use bma_types::{Code, ItemId, OrgId};
use bma_vault::hpke::Decapsulator;
use bma_vault::{
    Content, ExternalRef, ExternalSource, Injection, ItemAddress, ItemBinding, ItemPlain,
    SecretValue, write_version,
};
use exec_support::{
    Counter, FixedClock, NOW, ORG, PERSON, TestKeyring, WRITER, bytes, http_request, item_id,
};
use serde_json::{Value, json};
use std::str::FromStr;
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
    let plain = ItemPlain {
        content,
        binding: ItemBinding {
            hosts: vec![host.into()],
            ports: vec![443],
            allow_private: false,
            database: None,
        },
        inject: Injection::Bearer,
        tags: vec!["prod".into()],
        created_by: PERSON.into(),
        created_at: 1_893_456_000,
    };
    let address = ItemAddress {
        org: OrgId::from_str(ORG).unwrap(),
        item,
        version: 1,
    };
    let helper = bma_vault::hpke::KeyPair::derive(&[0x61; 32]).unwrap();
    let version = write_version(
        &WRITER,
        &address,
        &plain,
        &[*helper.public_key()],
        &mut Counter(item.as_u128() as u8),
    )
    .unwrap();
    json!({
        "item_id": item.to_string(), "version": 1, "vault": "private",
        "ciphertext": URL_SAFE_NO_PAD.encode(&version.ciphertext),
        "wrap": URL_SAFE_NO_PAD.encode(&version.wraps[0]),
        "signer": URL_SAFE_NO_PAD.encode(version.signer),
        "signature": URL_SAFE_NO_PAD.encode(&version.signature),
    })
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
