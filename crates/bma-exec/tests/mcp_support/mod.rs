//! Executors on the broker's scripted network, sealed items, `mcp_http` requests and OAuth
//! messages for the slice 11 tests. Made-up values and `example.com` hosts only. The including
//! test declares `support` (the broker's test servers) before this module.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::str::FromStr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, LazyLock};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_broker::Broker;
use bma_exec::{AllowAll, ExecResult, Executor, MemoryApprovals, MemoryHandles, Parts};
use bma_resolve::{Clock, HelperKeyring, Keyring, SealedItem, VaultKind};
use bma_types::{Code, ItemId, OrgId};
use bma_vault::hpke::{Decapsulator, KeyPair};
use bma_vault::{
    Content, Injection, ItemAddress, ItemBinding, ItemKey, ItemPlain, Random, SecretValue,
    TrustedSigners, UserVaultKey, write_version,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::support::{Handler, Net, Pki, Server};

pub const ORG: &str = "0192f0c0-1111-7000-8000-000000000001";
pub const PROJECT: &str = "0192f0c0-2222-7000-8000-000000000002";
pub const CONNECTION: &str = "0192f0c0-3333-7000-8000-000000000003";
pub const OTHER_CONNECTION: &str = "0192f0c0-3333-7000-8000-000000000004";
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

static WRITER: LazyLock<UserVaultKey> =
    LazyLock::new(|| UserVaultKey::generate(&mut Counter(0x33)).unwrap());
static WRITERS: LazyLock<TrustedSigners> = LazyLock::new(|| {
    let mut writers = TrustedSigners::new();
    writers.trust(WRITER.public().signing);
    writers
});
static HELPER: LazyLock<KeyPair> = LazyLock::new(|| KeyPair::derive(&[0x61; 32]).unwrap());

struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> u64 {
        NOW
    }
}

struct TestKeyring;

impl Keyring for TestKeyring {
    fn item_key(&self, item: &SealedItem) -> Result<ItemKey, Code> {
        HelperKeyring::new(&*HELPER as &dyn Decapsulator, &WRITERS).item_key(item)
    }
}

/// An executor with the helper's keyring on `broker`.
pub fn executor(broker: Broker) -> Executor {
    executor_with_gate(broker, Arc::new(AllowAll))
}

/// [`executor`] with `gate` in place of `AllowAll`.
pub fn executor_with_gate(broker: Broker, gate: Arc<dyn bma_exec::GateCheck>) -> Executor {
    Executor::new(Parts {
        broker,
        keyring: Arc::new(TestKeyring),
        op: None,
        bw: None,
        clock: Arc::new(FixedClock),
        handles: Arc::new(MemoryHandles::new()),
        gate,
        approvals: Arc::new(MemoryApprovals::default()),
        replica: "replica-a".into(),
    })
}

pub fn org() -> OrgId {
    OrgId::from_str(ORG).unwrap()
}

pub fn item_id(n: u8) -> ItemId {
    ItemId::from_str(&format!("0192f0c0-7777-7000-8000-0000000000{n:02x}")).unwrap()
}

/// A sealed private-vault value bound to `hosts`.
pub fn seal(item: ItemId, value: &[u8], hosts: &[&str], inject: Injection) -> SealedItem {
    seal_tagged(item, value, hosts, inject, &[])
}

/// [`seal`] with sealed `tags`.
pub fn seal_tagged(
    item: ItemId,
    value: &[u8],
    hosts: &[&str],
    inject: Injection,
    tags: &[&str],
) -> SealedItem {
    seal_at(item, 1, value, hosts, inject, tags)
}

/// [`seal_tagged`] at `version`.
pub fn seal_at(
    item: ItemId,
    version: u64,
    value: &[u8],
    hosts: &[&str],
    inject: Injection,
    tags: &[&str],
) -> SealedItem {
    let plain = ItemPlain {
        content: Content::Value(SecretValue::new(Zeroizing::new(value.to_vec())).unwrap()),
        binding: ItemBinding {
            hosts: hosts.iter().map(|h| (*h).to_owned()).collect(),
            ports: vec![443],
            allow_private: false,
            database: None,
        },
        inject,
        tags: tags.iter().map(|t| (*t).to_owned()).collect(),
        created_by: PERSON.into(),
        created_at: 1_893_456_000,
    };
    let address = ItemAddress {
        org: org(),
        item,
        version,
    };
    let version = write_version(
        &WRITER,
        &address,
        &plain,
        &[*HELPER.public_key()],
        &mut Counter(item.as_u128() as u8),
    )
    .unwrap();
    SealedItem {
        address,
        vault: VaultKind::Private,
        ciphertext: version.ciphertext,
        wrap: version.wraps[0].clone(),
        signer: version.signer,
        signature: version.signature,
    }
}

/// `sealed` as a request's `items` entry.
pub fn wire(sealed: &SealedItem) -> Value {
    json!({
        "item_id": sealed.address.item.to_string(),
        "version": sealed.address.version,
        "vault": "private",
        "ciphertext": URL_SAFE_NO_PAD.encode(&sealed.ciphertext),
        "wrap": URL_SAFE_NO_PAD.encode(&sealed.wrap),
        "signer": URL_SAFE_NO_PAD.encode(sealed.signer),
        "signature": URL_SAFE_NO_PAD.encode(&sealed.signature),
    })
}

static NEXT_ID: AtomicU32 = AtomicU32::new(0);

fn ulid() -> String {
    format!(
        "01JDZ8Y4W6T3V5Q2N7K9{:06}",
        NEXT_ID.fetch_add(1, Ordering::SeqCst)
    )
}

/// An `mcp_http` POST of `body` to `url`, on a connection with no secret and the row's `hosts`.
pub fn mcp_request(url: &str, headers: &[(&str, &str)], body: &[u8], hosts: &[&str]) -> Value {
    let headers: Vec<Value> = headers.iter().map(|(n, v)| json!([n, v])).collect();
    json!({
        "v": 1,
        "id": ulid(),
        "org": ORG,
        "project": { "id": PROJECT, "ref": "acme/app" },
        "actor": { "person": PERSON, "agent": null, "client": null, "run": null, "token_kind": "api" },
        "connection": { "id": CONNECTION, "kind": "mcp_http", "scope": {}, "hosts": hosts, "secret": null },
        "items": [],
        "request": {
            "method": "POST",
            "url": url,
            "headers": headers,
            "body_b64": URL_SAFE_NO_PAD.encode(body),
        },
        "limits": {},
        "nonce": NONCE,
        "exp": NOW + 300
    })
}

/// `request` with the connection's secret `reference` on `item`, and the request's `items`.
pub fn with_secret(mut request: Value, reference: &str, item: ItemId, items: &[Value]) -> Value {
    request["connection"]["secret"] = json!({
        "reference": reference,
        "item": item.to_string(),
        "fallback": [],
        "revoked": false,
        "expires_at": null
    });
    request["items"] = Value::Array(items.to_vec());
    request
}

pub async fn run(exec: &Executor, request: &Value) -> ExecResult {
    exec.run_json(&serde_json::to_vec(request).unwrap()).await
}

/// A TLS server for `host` on the scripted network at `ip`.
pub async fn serve(net: &Net, pki: &Pki, host: &str, ip: &str, handler: Handler) -> Server {
    let server = Server::start(pki.server(&[host], &[b"http/1.1"]), handler).await;
    net.answer(host, &[&[ip]]).route(ip, server.addr);
    server
}

/// The inline body of an `ok` result.
pub fn body_of(result: &ExecResult) -> Vec<u8> {
    match result.body.as_ref().unwrap() {
        bma_exec::BodyResult::Inline { inline_b64 } => URL_SAFE_NO_PAD.decode(inline_b64).unwrap(),
        other => panic!("not inline: {other:?}"),
    }
}

/// True when `text` holds any `width`-byte window of `secret`.
pub fn leaks(text: &str, secret: &str, width: usize) -> bool {
    secret
        .as_bytes()
        .windows(width)
        .any(|window| text.as_bytes().windows(width).any(|w| w == window))
}
