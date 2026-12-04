//! Item list binding of a bulk call (slice 19): an item whose request hash is not at its index is
//! refused, so is every item of a list with two hashes swapped; a good list hands
//! `list_hash(hashes)` to the gate; a proof that claims to cover a list is refused.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod exec_support;
mod pool_support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bma_broker::Refusal;
use bma_canon::{RequestHash, list_hash};
use bma_exec::{
    ExecResult, Executor, GateCheck, GateInput, GateOutcome, MemoryApprovals, MemoryHandles, Parts,
    Status,
};
use bma_types::Code;
use exec_support::{FixedClock, NOW, TestKeyring, bytes, http_request, ulid};
use pool_support::{KeepAlive, keep_alive};
use serde_json::{Value, json};
use support::{BOUND_IP, Net, Pki, broker};

const HOST: &str = "api.example.com";

/// Lets every call pass and keeps the list hash it was shown.
#[derive(Default)]
struct Recording(Mutex<Vec<Option<String>>>);

impl GateCheck for Recording {
    fn check(&self, input: &GateInput<'_>) -> Result<GateOutcome, Refusal> {
        self.0
            .lock()
            .unwrap()
            .push(input.list_hash.map(str::to_owned));
        Ok(GateOutcome::default())
    }
}

async fn world() -> (Executor, Arc<Recording>, KeepAlive) {
    let pki = Pki::new();
    let server = keep_alive(pki.server(&[HOST], &[b"http/1.1"]), Duration::ZERO).await;
    let net = Arc::new(Net::default());
    net.answer(HOST, &[&[BOUND_IP]])
        .route(BOUND_IP, server.addr);
    let gate = Arc::new(Recording::default());
    let exec = Executor::new(Parts {
        broker: broker(&net, &pki),
        keyring: Arc::new(TestKeyring),
        op: None,
        bw: None,
        clock: Arc::new(FixedClock(NOW)),
        handles: Arc::new(MemoryHandles::new()),
        gate: gate.clone(),
        approvals: Arc::new(MemoryApprovals::default()),
        replica: "replica-a".into(),
    });
    (exec, gate, server)
}

/// Item `n`: a `DELETE` of its own path.
fn item(n: usize) -> Value {
    let mut request = http_request(&format!("https://{HOST}/v1/items/{n}"), &[HOST]);
    request["request"]["method"] = json!("DELETE");
    request
}

async fn send(exec: &Executor, mut request: Value, hashes: &[String], index: usize) -> ExecResult {
    request["id"] = json!(ulid());
    request["bulk"] = json!({ "hashes": hashes, "index": index });
    exec.run_json(&bytes(&request)).await
}

/// Each item's request hash: the id is not part of the canonical request, so a first send
/// refused for its list answers the hash the real send has.
async fn hashes(exec: &Executor, items: &[Value]) -> Vec<String> {
    let mut found = Vec::new();
    for item in items {
        let probe = send(exec, item.clone(), &["0".repeat(64)], 0).await;
        assert_eq!(probe.cause.as_deref(), Some("bulk hash"), "{probe:?}");
        found.push(probe.request_hash.unwrap());
    }
    found
}

fn list_of(hashes: &[String]) -> String {
    let parsed: Vec<RequestHash> = hashes
        .iter()
        .map(|hex_text| RequestHash::from_bytes(hex::decode(hex_text).unwrap().try_into().unwrap()))
        .collect();
    list_hash(&parsed).to_hex()
}

#[tokio::test]
async fn an_item_not_at_its_index_or_a_swapped_list_is_refused() {
    let (exec, gate, server) = world().await;
    let items: Vec<Value> = (0..3).map(item).collect();
    let hashes = hashes(&exec, &items).await;
    // Item 0 sent as if it were item 1.
    let misplaced = send(&exec, items[0].clone(), &hashes, 1).await;
    assert_eq!(misplaced.status, Status::Refused);
    assert_eq!(misplaced.code, Some(Code::BrokerRequestInvalid));
    assert_eq!(misplaced.cause.as_deref(), Some("bulk hash"));
    // Two hashes swapped: both items are refused, the third still binds.
    let swapped = vec![hashes[1].clone(), hashes[0].clone(), hashes[2].clone()];
    for (index, item) in items.iter().enumerate().take(2) {
        let refused = send(&exec, item.clone(), &swapped, index).await;
        assert_eq!(refused.cause.as_deref(), Some("bulk hash"), "item {index}");
    }
    assert_eq!(server.requests(), 0, "nothing refused was sent");
    assert!(
        gate.0.lock().unwrap().is_empty(),
        "the gate never ran for a refused item"
    );
    let third = send(&exec, items[2].clone(), &swapped, 2).await;
    assert_eq!(third.status, Status::Ok, "{third:?}");
    assert_eq!(gate.0.lock().unwrap().pop(), Some(Some(list_of(&swapped))));
}

#[tokio::test]
async fn every_item_of_a_good_list_runs_and_the_gate_sees_its_list_hash() {
    let (exec, gate, server) = world().await;
    let items: Vec<Value> = (0..3).map(item).collect();
    let hashes = hashes(&exec, &items).await;
    let expected = list_of(&hashes);
    for (index, request) in items.iter().enumerate() {
        let result = send(&exec, request.clone(), &hashes, index).await;
        assert_eq!(result.status, Status::Ok, "{result:?}");
        assert_eq!(result.request_hash.as_ref(), Some(&hashes[index]));
    }
    assert_eq!(server.requests(), 3);
    let seen = gate.0.lock().unwrap().clone();
    assert_eq!(seen, vec![Some(expected); 3]);
    // A call that is not a bulk item shows the gate no list.
    let alone = exec.run_json(&bytes(&item(9))).await;
    assert_eq!(alone.status, Status::Ok);
    assert_eq!(gate.0.lock().unwrap().pop(), Some(None));
}

#[tokio::test]
async fn a_proof_that_claims_to_cover_a_list_is_refused() {
    let (exec, gate, server) = world().await;
    let items: Vec<Value> = (0..2).map(item).collect();
    let hashes = hashes(&exec, &items).await;
    for claim in ["list_hash", "items", "hashes"] {
        let mut request = items[0].clone();
        request["approval"] = json!({ claim: list_of(&hashes), "risk": "high" });
        let result = send(&exec, request, &hashes, 0).await;
        assert_eq!(
            result.code,
            Some(Code::HelperApprovalRefused),
            "{claim}: {result:?}"
        );
        assert_eq!(result.cause.as_deref(), Some("list approval"));
    }
    // A list of over 1,000 hashes, or an index outside it, is malformed.
    let long = vec![hashes[0].clone(); 1001];
    assert_eq!(
        send(&exec, items[0].clone(), &long, 0)
            .await
            .cause
            .as_deref(),
        Some("bulk")
    );
    assert_eq!(
        send(&exec, items[0].clone(), &hashes, 2)
            .await
            .cause
            .as_deref(),
        Some("bulk")
    );
    assert_eq!(server.requests(), 0);
    assert!(gate.0.lock().unwrap().is_empty());
}
