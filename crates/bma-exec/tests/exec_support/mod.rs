//! An executor on the broker's scripted network, sealed private-vault items, and `ExecRequest`
//! JSON for the executor's tests. Made-up values and `example.com` hosts only.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::str::FromStr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, LazyLock};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_broker::Broker;
use bma_exec::{AllowAll, Executor, MemoryApprovals, MemoryHandles, Parts};
use bma_resolve::{Clock, HelperKeyring, Keyring, Opened, SealedItem};
use bma_types::{Code, ItemId, OrgId};
use bma_vault::hpke::{Decapsulator, KeyPair};
use bma_vault::{
    Content, Injection, ItemAddress, ItemBinding, ItemPlain, Random, SecretValue, TrustedSigners,
    UserVaultKey, write_version,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

pub const ORG: &str = "0192f0c0-1111-7000-8000-000000000001";
pub const PROJECT: &str = "0192f0c0-2222-7000-8000-000000000002";
pub const OTHER_PROJECT: &str = "0192f0c0-2222-7000-8000-000000000003";
pub const CONNECTION: &str = "0192f0c0-3333-7000-8000-000000000003";
pub const PERSON: &str = "0192f0c0-4444-7000-8000-000000000004";
pub const NOW: u64 = 1_900_000_000;
pub const NONCE: &str = "AAAAAAAAAAAAAAAAAAAAAA";

pub struct Counter(pub u8);

impl Random for Counter {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Code> {
        for byte in out {
            self.0 = self.0.wrapping_add(1);
            *byte = self.0;
        }
        Ok(())
    }
}

/// The person who writes every item, and the helper's pinned writers.
pub static WRITER: LazyLock<UserVaultKey> =
    LazyLock::new(|| UserVaultKey::generate(&mut Counter(0x33)).unwrap());
static WRITERS: LazyLock<TrustedSigners> = LazyLock::new(|| {
    let mut writers = TrustedSigners::new();
    writers.trust(WRITER.public().signing);
    writers
});
static HELPER: LazyLock<KeyPair> = LazyLock::new(|| KeyPair::derive(&[0x61; 32]).unwrap());

pub struct FixedClock(pub u64);

impl Clock for FixedClock {
    fn now(&self) -> u64 {
        self.0
    }
}

/// An executor with the helper's keyring, on `broker`.
pub fn executor(broker: Broker, replica: &str) -> Executor {
    executor_with(broker, replica, Arc::new(MemoryHandles::new()))
}

/// The helper's keyring over the static test keys: a `HelperKeyring` per call.
pub struct TestKeyring;

impl Keyring for TestKeyring {
    fn open(&self, item: &SealedItem) -> Result<Opened, Code> {
        HelperKeyring::new(&*HELPER as &dyn Decapsulator, &WRITERS).open(item)
    }
}

pub fn executor_with(broker: Broker, replica: &str, handles: Arc<MemoryHandles>) -> Executor {
    Executor::new(Parts {
        broker,
        keyring: Arc::new(TestKeyring),
        op: None,
        bw: None,
        clock: Arc::new(FixedClock(NOW)),
        handles,
        gate: Arc::new(AllowAll),
        approvals: Arc::new(MemoryApprovals::default()),
        replica: replica.into(),
    })
}

pub fn item_id(n: u8) -> ItemId {
    ItemId::from_str(&format!("0192f0c0-7777-7000-8000-0000000000{n:02x}")).unwrap()
}

/// A sealed private-vault `bma://` value bound to `hosts`, as the request's `items` entry.
pub fn sealed_value(item: ItemId, value: &[u8], hosts: &[&str], inject: Injection) -> Value {
    sealed_version(item, 1, value, hosts, inject)
}

/// [`sealed_value`] at `version`: a rotation.
pub fn sealed_version(
    item: ItemId,
    at_version: u64,
    value: &[u8],
    hosts: &[&str],
    inject: Injection,
) -> Value {
    let value = SecretValue::new(Zeroizing::new(value.to_vec())).unwrap();
    sealed_content(item, at_version, Content::Value(value), hosts, inject)
}

/// [`sealed_version`] of any content: a value, or the place of one in a vendor's vault.
pub fn sealed_content(
    item: ItemId,
    at_version: u64,
    content: Content,
    hosts: &[&str],
    inject: Injection,
) -> Value {
    let plain = ItemPlain {
        content,
        binding: ItemBinding {
            hosts: hosts.iter().map(|h| (*h).to_owned()).collect(),
            ports: vec![443],
            allow_private: false,
            database: None,
        },
        inject,
        tags: vec!["prod".into()],
        created_by: PERSON.into(),
        created_at: 1_893_456_000,
    };
    let address = ItemAddress {
        org: OrgId::from_str(ORG).unwrap(),
        item,
        version: at_version,
    };
    let version = write_version(
        &WRITER,
        &address,
        &plain,
        &[*HELPER.public_key()],
        &mut Counter(item.as_u128() as u8),
    )
    .unwrap();
    json!({
        "item_id": item.to_string(),
        "version": at_version,
        "vault": "private",
        "ciphertext": URL_SAFE_NO_PAD.encode(&version.ciphertext),
        "wrap": URL_SAFE_NO_PAD.encode(&version.wraps[0]),
        "signer": URL_SAFE_NO_PAD.encode(version.signer),
        "signature": URL_SAFE_NO_PAD.encode(&version.signature),
    })
}

static NEXT_ID: AtomicU32 = AtomicU32::new(0);

/// A fresh ULID.
pub fn ulid() -> String {
    format!(
        "01JDZ8Y4W6T3V5Q2N7K9{:06}",
        NEXT_ID.fetch_add(1, Ordering::SeqCst)
    )
}

/// A `http` request to `url` on a connection with no secret and the row's `hosts`.
pub fn http_request(url: &str, hosts: &[&str]) -> Value {
    json!({
        "v": 1,
        "id": ulid(),
        "org": ORG,
        "project": { "id": PROJECT, "ref": "acme/app" },
        "actor": { "person": PERSON, "agent": null, "client": null, "run": null, "token_kind": "api" },
        "connection": {
            "id": CONNECTION,
            "kind": "http",
            "scope": {},
            "hosts": hosts,
            "secret": null
        },
        "items": [],
        "request": { "method": "GET", "url": url, "headers": [], "body_b64": null },
        "limits": {},
        "nonce": NONCE,
        "exp": NOW + 300
    })
}

/// [`http_request`] with the connection's secret `item` (a `bma://` reference) and its items.
pub fn with_secret(mut request: Value, item: ItemId, items: Vec<Value>) -> Value {
    request["connection"]["secret"] = json!({
        "reference": "bma://api-key",
        "item": item.to_string(),
        "fallback": [],
        "revoked": false,
        "expires_at": null
    });
    request["items"] = Value::Array(items);
    request
}

pub fn bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

pub fn decode(text: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(text).unwrap()
}
