//! Release and regate through the routes: who gets a value as ciphertext, who may change the
//! signed gates, and what may be sealed under them at all.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_sidecar::testing::*;
use bma_vault::hpke::{Decapsulator, KeyPair};
use bma_vault::{OsRandom, format::sha256_hex};
use http::StatusCode;
use serde_json::{Value, json};

const VALUE: &[u8] = b"not-a-real-token-0001";

fn code(answer: Result<Value, String>) -> String {
    answer.unwrap_err()
}

#[tokio::test(flavor = "multi_thread")]
async fn regate_needs_a_key_of_the_old_set_and_release_a_listed_device() {
    let two = TwoReplicas::new();
    let approver = Approver::new(3);
    let v1 = address(1, 7, 1);
    let device = KeyPair::generate(&mut OsRandom).unwrap();
    let mut entered = plain(VALUE, two.now());
    entered.extension_keys_sha256 = vec![sha256_hex(device.public_key())];
    let first = two.seal_active(&two.a, v1, &entered).await;

    // Release: to the listed key, once per call id, as ciphertext.
    let release = |key: &[u8], call: &str| {
        json!({
            "org": v1.org, "secret": v1.secret, "version": 1, "envelope": b64(&first.envelope),
            "device_public_key": b64(key), "call_id": call,
        })
    };
    let body = release(device.public_key(), "call-1");
    let released = two.b.outcome("/v1/vault/release", &body).await.unwrap();
    assert!(released["ciphertext"].as_str().unwrap().len() > 40);
    assert!(!released.to_string().contains("not-a-real"));
    let replayed = two.a.outcome("/v1/vault/release", &body).await;
    assert_eq!(code(replayed), "X_BROKER_REQUEST_REPLAYED");
    let other = KeyPair::generate(&mut OsRandom).unwrap();
    let refused = two
        .a
        .outcome("/v1/vault/release", &release(other.public_key(), "call-2"))
        .await;
    assert_eq!(code(refused), "X_SECRET_NOT_GRANTED");

    // A secret whose value may be released takes no signed gates.
    let regate_of = |at: bma_vault::managed::ManagedAddress| {
        move |version: u64, envelope: &[u8], statement: &[u8], signed: Value| {
            json!({
                "org": at.org, "secret": at.secret, "version": version,
                "envelope": b64(envelope), "statement": b64(statement), "signature": signed,
            })
        }
    };
    let on = gate_change(v1, Some(approver.gates(&["destroy_data"])));
    let body = regate_of(v1)(1, &first.envelope, &on, Value::Null);
    let refused = two.a.outcome("/v1/vault/regate", &body).await;
    assert_eq!(code(refused), "X_SECRET_VALUE_INVALID");

    // Turning signed gates on for a secret without them needs no signature; lowering them does.
    // A class that could never match the secret is refused, and the answer says why.
    let v1 = address(1, 8, 1);
    let regate = regate_of(v1);
    let mut entered = plain(VALUE, two.now());
    entered.tags = vec!["stripe".into()];
    let untagged = two.seal_active(&two.a, v1, &entered).await;
    let on = gate_change(v1, Some(approver.gates(&["payment"])));
    let body = regate(1, &untagged.envelope, &on, Value::Null);
    let (_, answer) = two.a.post("/v1/vault/regate", &body).await;
    assert_eq!(answer["code"], "X_SECRET_VALUE_INVALID");
    assert_eq!(answer["cause"], bma_managed::UNREACHABLE_CLASS);
    let v1 = address(1, 9, 1);
    let regate = regate_of(v1);
    entered = plain(VALUE, two.now());
    entered.tags = vec!["payments".into()];
    let first = two.seal_active(&two.a, v1, &entered).await;
    let on = gate_change(v1, Some(approver.gates(&["payment"])));
    let body = regate(1, &first.envelope, &on, Value::Null);
    let gated = two.a.outcome("/v1/vault/regate", &body).await.unwrap();
    assert_eq!(gated["version"], 2);
    let gated = sealed_of(&gated);
    let v2 = address(1, 9, 2);
    let won = two
        .b
        .outcome("/v1/vault/activate", &activate_body(v2, &gated))
        .await;
    assert_eq!(won.unwrap()["active"], true);
    let off = gate_change(v2, None);
    let unsigned = regate(2, &gated.envelope, &off, Value::Null);
    let refused = two.a.outcome("/v1/vault/regate", &unsigned).await;
    assert_eq!(code(refused), "X_HELPER_GATE_SIGNATURE");
    let stranger = Approver::new(9);
    for (signer, accepted) in [(&stranger, false), (&approver, true)] {
        let signed = json!({
            "signer_spki": b64(&signer.spki), "signature": b64(&signer.sign(&off)),
        });
        let answer = two
            .b
            .outcome(
                "/v1/vault/regate",
                &regate(2, &gated.envelope, &off, signed),
            )
            .await;
        assert_eq!(answer.is_ok(), accepted, "{answer:?}");
    }
    // The retired envelope regates nowhere.
    let stale = regate(1, &first.envelope, &on, Value::Null);
    assert_eq!(
        code(two.b.outcome("/v1/vault/regate", &stale).await),
        "X_SECRET_REVOKED"
    );
}

/// "Require my phone" with a class whose rule could never fire on this secret is refused at
/// seal, with the sentence the app shows: it used to seal, and nothing was ever gated.
#[tokio::test(flavor = "multi_thread")]
async fn a_seal_with_a_class_that_can_never_match_answers_its_cause() {
    let two = TwoReplicas::new();
    let approver = Approver::new(3);
    let at = address(1, 7, 1);
    let mut entered = plain(VALUE, two.now());
    entered.tags = vec!["stripe".into()];
    entered.signed_gates = Some(approver.gates(&["payment"]));
    let (status, answer) = two
        .a
        .post("/v1/vault/seal", &two.seal_body(at, &entered))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer["code"], "X_SECRET_VALUE_INVALID", "{answer}");
    assert_eq!(answer["cause"], bma_managed::UNREACHABLE_CLASS);
    assert!(
        !answer.to_string().contains("stripe"),
        "nothing of the entry is echoed"
    );
    // Tagged for its class, it seals.
    entered = plain(VALUE, two.now());
    entered.tags = vec!["payments".into()];
    entered.signed_gates = Some(approver.gates(&["payment"]));
    let sealed = two
        .a
        .outcome("/v1/vault/seal", &two.seal_body(at, &entered))
        .await;
    assert_eq!(sealed.unwrap()["version"], 1);
}
