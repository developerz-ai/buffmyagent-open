//! The world of the `s3_presign` tests (104/28): an executor with a clock of the test's choosing
//! and a gate that records what it saw, sealed `aws_sigv4` items for an S3 store, `ExecRequest`
//! JSON, and the live store.
//!
//! The live store is any S3 compatible server reached over plain HTTP at `BMA_TEST_S3_URL`
//! (`http://127.0.0.1:<port>`; [`live`]), with the throwaway root keys `BMA_TEST_S3_ACCESS_KEY` and
//! `BMA_TEST_S3_SECRET_KEY`: CI's `s3` job runs one as a service container. Without them a live
//! test is skipped with a note; with `BMA_TEST_S3_REQUIRED=1` it fails instead. A link is always
//! `https`, so the test terminates TLS itself ([`live::front`]: a certificate of the test authority for
//! `s3.example.com`, the bytes pumped to the server as they are), and every request reaches it
//! through `bma-broker`, the one HTTP client, on the scripted network. Made-up values only.
//!
//! Included by path with `mod support;` (bma-broker's) and `mod exec_support;` beside it.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod cases;
pub mod live;

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use bma_broker::Refusal;
use bma_exec::presign_message::{PresignResult, gate_effect};
use bma_exec::{
    ExecResult, Executor, GateCheck, GateInput, GateOutcome, MemoryApprovals, MemoryHandles, Parts,
};
use bma_resolve::Clock;
use bma_types::{Code, ItemId};
use bma_vault::Injection;
use serde_json::{Value, json};

use crate::exec_support::{
    CONNECTION, NONCE, ORG, PERSON, PROJECT, TestKeyring, bytes, sealed_value, ulid,
};
use crate::support::{Net, Pki, broker};

/// The store's host, as the link names it. Resolved by the scripted network only.
pub const HOST: &str = "s3.example.com";
/// The connection's prefix.
pub const PREFIX: &str = "org-a/proj-b/";
/// The signing region.
pub const REGION: &str = "us-east-1";
/// Keys of the offline tests: made up, accepted by no server.
pub const FAKE_KEY_ID: &str = "AKIDBMATESTEXAMPLE";
pub const FAKE_SECRET: &str = "not-a-real-s3-secret-key-0001";

/// Unix seconds now, from the system clock.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A clock that reads the system clock moved by `offset` seconds (negative: in the past).
pub struct Shifted(pub i64);

impl Clock for Shifted {
    fn now(&self) -> u64 {
        unix_now().saturating_add_signed(self.0)
    }
}

/// A clock that always reads the same second.
pub struct Fixed(pub u64);

impl Clock for Fixed {
    fn now(&self) -> u64 {
        self.0
    }
}

/// What the gate saw of one call: its canonical method and URL, and the effect it read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    pub method: String,
    pub url: String,
    pub effect: String,
}

/// A gate that records every call and refuses a `delete` effect (an overwrite) when told to.
#[derive(Default)]
pub struct Recording {
    pub seen: Mutex<Vec<Seen>>,
    pub refuse_delete: bool,
}

impl GateCheck for Recording {
    fn check(&self, input: &GateInput<'_>) -> Result<GateOutcome, Refusal> {
        let effect = gate_effect(input.request).unwrap_or("none").to_owned();
        let refuse = self.refuse_delete && effect == "delete";
        self.seen.lock().unwrap().push(Seen {
            method: input.canonical.method.clone(),
            url: input.canonical.url.clone(),
            effect,
        });
        if refuse {
            return Err(Refusal::from(Code::HelperApprovalRefused).with_cause("missing"));
        }
        Ok(GateOutcome { matched: refuse })
    }
}

/// An executor and everything the test reads back.
pub struct World {
    pub exec: Executor,
    pub gate: Arc<Recording>,
    pub net: Arc<Net>,
    pub pki: Pki,
    pub clock_now: Arc<dyn Clock + Send + Sync>,
}

/// An executor on the cloud profile over a fresh scripted network, reading `clock`, gated by a
/// [`Recording`] (refusing overwrites when `refuse_delete`).
pub fn world(clock: Arc<dyn Clock + Send + Sync>, refuse_delete: bool) -> World {
    let (net, pki) = (Arc::new(Net::default()), Pki::new());
    let gate = Arc::new(Recording {
        refuse_delete,
        ..Recording::default()
    });
    let exec = Executor::new(Parts {
        broker: broker(&net, &pki),
        keyring: Arc::new(TestKeyring),
        op: None,
        bw: None,
        clock: clock.clone(),
        handles: Arc::new(MemoryHandles::new()),
        gate: gate.clone(),
        approvals: Arc::new(MemoryApprovals::default()),
        replica: "presign".into(),
    });
    World {
        exec,
        gate,
        net,
        pki,
        clock_now: clock,
    }
}

/// The JCS value an `aws_sigv4` item holds.
pub fn aws_value(key_id: &str, secret: &str) -> Vec<u8> {
    json!({ "access_key_id": key_id, "secret_access_key": secret })
        .to_string()
        .into_bytes()
}

/// A sealed `aws_sigv4` item (service `service`) bound to `hosts` on 443.
pub fn sealed_s3(item: ItemId, key_id: &str, secret: &str, hosts: &[&str], service: &str) -> Value {
    let inject = Injection::AwsSigv4 {
        region: REGION.into(),
        service: service.into(),
    };
    sealed_value(item, &aws_value(key_id, secret), hosts, inject)
}

/// `connection.s3` for `bucket` at [`HOST`], path style, every provider flag on.
pub fn s3_fields(bucket: &str) -> Value {
    json!({
        "endpoint": HOST, "bucket": bucket, "prefix": PREFIX, "path_style": true,
        "create_only_enforced": true, "size_enforced": true, "share_links": false
    })
}

/// An `s3_presign` request for `kind` on a connection with `s3` fields and the sealed `item`,
/// valid for five minutes from `now`.
pub fn presign_request(now: u64, s3: Value, item: Value, kind: Value) -> Value {
    let item_id = item["item_id"].clone();
    let endpoint = s3["endpoint"].as_str().unwrap();
    let host = match s3["path_style"].as_bool() {
        Some(false) => format!("{}.{endpoint}", s3["bucket"].as_str().unwrap()),
        _ => endpoint.to_owned(),
    };
    json!({
        "v": 1,
        "id": ulid(),
        "org": ORG,
        "project": { "id": PROJECT, "ref": "acme/app" },
        "actor": { "person": PERSON, "agent": null, "client": null, "run": null, "token_kind": "api" },
        "connection": {
            "id": CONNECTION,
            "kind": "s3_presign",
            "hosts": [host],
            "secret": { "reference": "bma://s3-key", "item": item_id },
            "s3": s3
        },
        "items": [item],
        "request": kind,
        "nonce": NONCE,
        "exp": now + 300
    })
}

/// Runs `request` on `world`'s executor.
pub async fn run(world: &World, request: &Value) -> ExecResult {
    world.exec.run_json(&bytes(request)).await
}

/// The link of an `ok` result.
pub fn link(result: &ExecResult) -> &PresignResult {
    assert!(result.code.is_none(), "{result:?}");
    result.presign.as_ref().expect("a link")
}

/// The refusal code of `result`, as text.
pub fn code(result: &ExecResult) -> &'static str {
    result.code.expect("a refusal").as_str()
}
