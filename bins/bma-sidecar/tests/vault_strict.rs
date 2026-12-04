//! The vault routes are as strict as their contract (`proto/sidecar.v1.openapi.json`), and a
//! destroy answers what it did inside its time budget.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::Cell;
use std::sync::Arc;

use bma_managed::testing::{Interposed, World};
use bma_sidecar::testing::*;
use bma_sidecar::vault::destroy::{Destroyed, destroy_listed};
use bma_types::Code;
use http::StatusCode;
use serde_json::{Value, json};

const VALUE: &[u8] = b"not-a-real-token-0001";

async fn refused_as_shape(two: &TwoReplicas, path: &str, body: &Value) {
    let (status, answer) = two.a.post(path, body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{path} {body}: {answer}");
    assert_eq!(answer["code"], "X_BROKER_REQUEST_INVALID");
    assert_eq!(answer["cause"], "shape");
}

/// The contract says `version` is at least 1 and `expected` is required (null or at least 1).
/// The handlers took a version of 0 and answered a 200 refusal later, and took an `activate`
/// with no `expected` at all as a first activation.
#[tokio::test(flavor = "multi_thread")]
async fn a_version_of_zero_or_a_missing_expected_is_a_body_that_does_not_parse() {
    let two = TwoReplicas::new();
    let at = address(1, 7, 1);
    let sealed = two.seal(&two.a, at, &plain(VALUE, two.now())).await;
    let good = activate_body(at, &sealed);

    let mut missing = good.clone();
    missing.as_object_mut().unwrap().remove("expected");
    refused_as_shape(&two, "/v1/vault/activate", &missing).await;
    let mut zero = good.clone();
    zero["expected"] = json!(0);
    refused_as_shape(&two, "/v1/vault/activate", &zero).await;
    // Nothing above activated anything.
    let path = format!("/v1/vault/active?org={}&secret={}", at.org, at.secret);
    assert_eq!(two.b.get(&path).await.1["result"]["pointer"], Value::Null);

    let envelope = good["envelope"].clone();
    let dk_id = good["dk_id"].clone();
    let bodies = [
        (
            "/v1/vault/seal",
            two.seal_body(at, &plain(VALUE, two.now())),
        ),
        ("/v1/vault/activate", good.clone()),
        (
            "/v1/vault/abandon",
            json!({ "org": at.org, "secret": at.secret, "version": 1, "dk_id": dk_id }),
        ),
        (
            "/v1/vault/regate",
            json!({
                "org": at.org, "secret": at.secret, "version": 1, "envelope": envelope,
                "statement": "AAAA"
            }),
        ),
        (
            "/v1/vault/release",
            json!({
                "org": at.org, "secret": at.secret, "version": 1, "envelope": envelope,
                "device_public_key": "AAAA", "call_id": "call-1"
            }),
        ),
    ];
    for (path, mut body) in bodies {
        body["version"] = json!(0);
        refused_as_shape(&two, path, &body).await;
    }
    // The body as the contract writes it still activates.
    let won = two.a.outcome("/v1/vault/activate", &good).await.unwrap();
    assert_eq!(won["active"], true);
}

/// A destroy of many secrets works inside a budget and says how far it got; it used to run to
/// the end with no deadline, and a failure on the way answered a refusal with no count.
#[test]
fn a_destroy_answers_what_it_did_when_its_time_is_up_or_the_key_store_stops() {
    let dir = tempfile::tempdir().unwrap();
    let world = Arc::new(World::open(dir.path()));
    let now = world.clock.now();
    let secrets: Vec<_> = (7..11)
        .map(|secret| {
            let at = bma_managed::testing::address(1, secret, 1);
            world.seal_active(&world.a, at, &bma_managed::testing::plain(VALUE, now));
            at.secret
        })
        .collect();
    let org = bma_managed::testing::address(1, 0, 1).org;

    // Out of time from the start: one secret all the same, so every call makes progress.
    let first = destroy_listed(&world.a.vault, org, &secrets, &|| false).unwrap();
    let partial = |destroyed, processed| Destroyed {
        destroyed,
        processed,
        complete: false,
        next: None,
    };
    assert_eq!(first, partial(1, 1));
    // Time for one more after the first.
    let asked = Cell::new(0);
    let once = || asked.replace(asked.get() + 1) < 1;
    let more = destroy_listed(&world.a.vault, org, &secrets[1..], &once).unwrap();
    assert_eq!(more, partial(2, 2));

    // The key store stops answering after the first secret of a call: what was done is
    // answered, and the rest, sent again, reads the refusal.
    let stalled = Interposed::over(world.a.keys.clone());
    let slow = world.vault_over(stalled.clone());
    let down = world.clone();
    stalled.before_get(&format!("active/{org}/{}", secrets[3]), move || {
        down.a.keys.fail_after(0);
    });
    let stopped = destroy_listed(&slow, org, &secrets[2..], &|| true).unwrap();
    assert_eq!(stopped, partial(0, 1));
    assert_eq!(
        destroy_listed(&slow, org, &secrets[3..], &|| true),
        Err(Code::SecretSourceUnavailable)
    );
    world.a.keys.heal();
    let done = destroy_listed(&slow, org, &secrets[3..], &|| true).unwrap();
    assert_eq!(
        (done.destroyed, done.processed, done.complete),
        (1, 1, true)
    );
}
