//! Signed gates the app cannot lower, on two replicas: a call a sealed class gates runs only
//! with a proof by a key the envelope lists, once, on one replica. The app's consent is not
//! enough, and nothing in the request lowers the set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_sidecar::testing::*;
use bma_vault::managed::ManagedAddress;
use serde_json::{Value, json};

const VALUE: &[u8] = b"not-a-real-token-0001";
const URL: &str = "https://api.example.com/v1/charges";

fn ok(_: &Recorded) -> Vec<Vec<u8>> {
    reply(200, &[("content-type", "text/plain")], b"charged")
}

/// A payments secret: gated by `approver` for class `payment` when `gated`.
async fn payments(two: &TwoReplicas, at: ManagedAddress, approver: Option<&Approver>) -> Vec<u8> {
    let mut entered = plain(VALUE, two.now());
    entered.tags = vec!["payments".into()];
    entered.signed_gates = approver.map(|approver| approver.gates(&["payment"]));
    two.seal_active(&two.a, at, &entered).await.envelope
}

fn charge(two: &TwoReplicas, n: u64, at: ManagedAddress, envelope: &[u8]) -> Value {
    with_body(
        managed_exec(n, two.now(), at, envelope, "POST", URL),
        br#"{"amount":100}"#,
    )
}

fn reason(result: &Value) -> (&str, &str) {
    (
        result["code"].as_str().unwrap_or_default(),
        result["cause"].as_str().unwrap_or_default(),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn a_gated_call_needs_a_proof_by_a_listed_key_and_consent_is_not_enough() {
    let two = TwoReplicas::new();
    let api = two.upstream("api.example.com", BOUND_IP, ok).await;
    let (approver, stranger) = (Approver::new(3), Approver::new(9));
    let at = address(1, 7, 1);
    let envelope = payments(&two, at, Some(&approver)).await;

    let bare = charge(&two, 1, at, &envelope);
    let refused = two.a.exec(&bare).await;
    assert_eq!(
        reason(&refused),
        ("X_HELPER_APPROVAL_REFUSED", "missing"),
        "{refused}"
    );
    // The app says the person confirmed, from an attended client.
    let mut consented = charge(&two, 2, at, &envelope);
    consented["consent"] = json!({ "confirmed_by_user": true, "attended": true });
    consented["actor"]["token_kind"] = json!("client");
    let refused = two.b.exec(&consented).await;
    assert_eq!(
        reason(&refused),
        ("X_HELPER_APPROVAL_REFUSED", "missing"),
        "{refused}"
    );
    // A valid signature by a key the envelope does not list, its public key supplied.
    let mut forged = charge(&two, 3, at, &envelope);
    forged["approval"] = request_proof(&stranger, &forged);
    let refused = two.a.exec(&forged).await;
    assert_eq!(
        reason(&refused),
        ("X_HELPER_APPROVAL_REFUSED", "unknown_key"),
        "{refused}"
    );
    // The listed key's id claimed over the stranger's key and signature.
    let mut claimed = charge(&two, 4, at, &envelope);
    let mut approval = request_proof(&stranger, &claimed);
    approval["signatures"][0]["key"] = json!(approver.key_sha256());
    claimed["approval"] = approval;
    let refused = two.a.exec(&claimed).await;
    assert_eq!(
        reason(&refused),
        ("X_HELPER_APPROVAL_REFUSED", "unknown_key"),
        "{refused}"
    );
    // A proof for another request: other bytes than the ones about to be sent.
    let mut moved = charge(&two, 5, at, &envelope);
    moved["approval"] = request_proof(&approver, &charge(&two, 6, at, &envelope));
    let refused = two.a.exec(&moved).await;
    assert_eq!(
        reason(&refused),
        ("X_HELPER_APPROVAL_REFUSED", "hash_mismatch"),
        "{refused}"
    );
    // The listed key without its public key: nothing to verify against.
    let mut keyless = charge(&two, 7, at, &envelope);
    let mut approval = request_proof(&approver, &keyless);
    approval.as_object_mut().unwrap().remove("keys");
    keyless["approval"] = approval;
    let refused = two.a.exec(&keyless).await;
    assert_eq!(
        reason(&refused),
        ("X_HELPER_APPROVAL_REFUSED", "unknown_key"),
        "{refused}"
    );
    assert!(api.requests().is_empty(), "a refused call was sent");

    // A read through the same secret matches no rule of the class: it runs as before.
    let read = managed_exec(8, two.now(), at, &envelope, "GET", URL);
    assert_eq!(two.a.exec(&read).await["status"], "ok");
    assert_eq!(api.requests().len(), 1);
}

/// Review round 3 (B3, B5): a `GET` that carries a method-override header is a write on many
/// servers. The header names reach the gate from the request the executor is about to send:
/// this is a real `/v1/exec` call, so the executor's own hand-over is what is tested.
#[tokio::test(flavor = "multi_thread")]
async fn a_read_that_carries_a_method_override_header_needs_a_proof() {
    let two = TwoReplicas::new();
    let api = two.upstream("api.example.com", BOUND_IP, ok).await;
    let approver = Approver::new(3);
    let at = address(1, 7, 1);
    let envelope = payments(&two, at, Some(&approver)).await;
    let spellings = [
        "x-http-method-override",
        "X-HTTP-Method-Override",
        "x_http_method_override",
        "x-http-method",
        "x-method-override",
    ];
    for (n, name) in (1u64..).zip(spellings) {
        let mut overridden = managed_exec(n, two.now(), at, &envelope, "GET", URL);
        overridden["request"]["headers"] = json!([["accept", "*/*"], [name, "POST"]]);
        overridden["consent"] = json!({ "confirmed_by_user": true, "attended": true });
        let replica = if n % 2 == 0 { &two.a } else { &two.b };
        let refused = replica.exec(&overridden).await;
        assert_eq!(
            reason(&refused),
            ("X_HELPER_APPROVAL_REFUSED", "missing"),
            "{name}: {refused}"
        );
    }
    assert!(api.requests().is_empty(), "an overridden read was sent");
    // The same read with a header that overrides nothing runs.
    let mut plain_read = managed_exec(9, two.now(), at, &envelope, "GET", URL);
    plain_read["request"]["headers"] = json!([["accept", "*/*"], ["x-request-id", "r-1"]]);
    assert_eq!(two.a.exec(&plain_read).await["status"], "ok");
    assert_eq!(api.requests().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_valid_proof_runs_once_and_is_refused_on_the_other_replica() {
    let two = TwoReplicas::new();
    let api = two.upstream("api.example.com", BOUND_IP, ok).await;
    let approver = Approver::new(3);
    let at = address(1, 7, 1);
    let envelope = payments(&two, at, Some(&approver)).await;
    let mut approved = charge(&two, 1, at, &envelope);
    approved["approval"] = request_proof(&approver, &approved);
    let result = two.a.exec(&approved).await;
    assert_eq!(result["status"], "ok", "{result}");
    assert_eq!(api.requests().len(), 1);
    // The very same message on the replica that has never seen its id.
    let replayed = two.b.exec(&approved).await;
    assert_eq!(replayed["code"], "X_HELPER_APPROVAL_REFUSED", "{replayed}");
    // And on a replica started after the proof was spent.
    let late = two.replica("replica-c").exec(&approved).await;
    assert_eq!(late["code"], "X_HELPER_APPROVAL_REFUSED", "{late}");
    assert_eq!(api.requests().len(), 1, "the proof ran twice");
    // A call that outlives a day cannot keep its nonce spent that long: refused, not run.
    let mut long = charge(&two, 2, at, &envelope);
    long["exp"] = json!(two.now() + 2 * 86_400);
    long["approval"] = request_proof(&approver, &long);
    let refused = two.b.exec(&long).await;
    assert_eq!(refused["code"], "X_HELPER_APPROVAL_REFUSED", "{refused}");
    assert_eq!(api.requests().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn without_signed_gates_the_app_decides_and_a_new_set_takes_effect_at_the_swap() {
    let two = TwoReplicas::new();
    let api = two.upstream("api.example.com", BOUND_IP, ok).await;
    let approver = Approver::new(3);
    let v1 = address(1, 7, 1);
    let open = payments(&two, v1, None).await;
    for (n, replica) in [(1, &two.a), (2, &two.b)] {
        let result = replica.exec(&charge(&two, n, v1, &open)).await;
        assert_eq!(result["status"], "ok", "{}: {result}", replica.name);
    }
    // The person turns the switch on: a regate, then the pointer's swap.
    let statement = gate_change(v1, Some(approver.gates(&["payment"])));
    let body = json!({
        "org": v1.org, "secret": v1.secret, "version": 1, "envelope": b64(&open),
        "statement": b64(&statement),
    });
    let gated = sealed_of(&two.a.outcome("/v1/vault/regate", &body).await.unwrap());
    let v2 = address(1, 7, 2);
    // Before the swap the old policy holds and the new envelope opens nowhere.
    assert_eq!(
        two.b.exec(&charge(&two, 3, v1, &open)).await["status"],
        "ok"
    );
    let early = two.b.exec(&charge(&two, 4, v2, &gated.envelope)).await;
    assert_eq!(early["code"], "X_SECRET_REVOKED", "{early}");
    let won = two
        .a
        .outcome("/v1/vault/activate", &activate_body(v2, &gated))
        .await;
    assert_eq!(won.unwrap()["active"], true);
    let sent = api.requests().len();
    // From the swap, with no eviction sent to either warm replica: the ungated envelope is
    // dead, and the gated one needs a proof.
    for (n, replica) in [(5, &two.a), (6, &two.b)] {
        let old = replica.exec(&charge(&two, n, v1, &open)).await;
        assert_eq!(old["code"], "X_SECRET_REVOKED", "{}: {old}", replica.name);
        let new = replica
            .exec(&charge(&two, n + 10, v2, &gated.envelope))
            .await;
        assert_eq!(
            reason(&new),
            ("X_HELPER_APPROVAL_REFUSED", "missing"),
            "{new}"
        );
    }
    assert_eq!(api.requests().len(), sent);
}
