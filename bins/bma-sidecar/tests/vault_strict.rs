//! The vault routes are as strict as their contract (`proto/sidecar.v1.openapi.json`), and a
//! destroy answers what it did inside its time budget.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::Cell;
use std::sync::Arc;

use bma_keysvc::KeyService;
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

    // Out of time from the start: the first secret is destroyed all the same (nothing opens it
    // from here), so every call makes progress. Its key objects wait for the next call, and
    // until they are gone it is not counted as processed (review round 2, B3: the budget is
    // asked before every delete, so one secret with many key objects cannot outlast it).
    let first = destroy_listed(&world.a.vault, org, &secrets, &|| false).unwrap();
    let partial = |destroyed, processed| Destroyed {
        destroyed,
        processed,
        complete: false,
        next: None,
    };
    assert_eq!(first, partial(1, 0));
    assert_eq!(world.a.keys.list("dk/").unwrap().len(), 4);
    let again = destroy_listed(&world.a.vault, org, &secrets[..1], &|| true).unwrap();
    assert_eq!(
        (again.destroyed, again.processed, again.complete),
        (0, 1, true)
    );
    assert_eq!(world.a.keys.list("dk/").unwrap().len(), 3);
    // Time for one delete: one secret is done, the next is not started.
    let asked = Cell::new(0);
    let once = || asked.replace(asked.get() + 1) < 1;
    let more = destroy_listed(&world.a.vault, org, &secrets[1..], &once).unwrap();
    assert_eq!(more, partial(1, 1));

    // The key store stops answering after the first secret of a call: what was done is
    // answered, and the rest, sent again, reads the refusal.
    let stalled = Interposed::over(world.a.keys.clone());
    let slow = world.vault_over(stalled.clone());
    let down = world.clone();
    stalled.before_get(&format!("active/{org}/{}", secrets[3]), move || {
        down.a.keys.fail_after(0);
    });
    let stopped = destroy_listed(&slow, org, &secrets[2..], &|| true).unwrap();
    assert_eq!(stopped, partial(1, 1));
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

/// Review round 2 (B11): the bodies are as strict as the contract. A call id outside its
/// pattern and a destroy of more than 1000 secrets are bodies that do not parse (HTTP 400, not
/// a 200 refusal), and a vault body is cut off at 1 MiB as it arrives.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_id_a_long_list_and_a_large_body_are_refused_as_the_contract_says() {
    let two = TwoReplicas::new();
    let at = address(1, 7, 1);
    for call_id in ["", "a/b", "has space", &"x".repeat(129)] {
        let release = json!({
            "org": at.org, "secret": at.secret, "version": 1, "envelope": "AAAA",
            "device_public_key": "AAAA", "call_id": call_id
        });
        refused_as_shape(&two, "/v1/vault/release", &release).await;
    }
    let many: Vec<_> = (0..1001u128)
        .map(|secret| bma_managed::testing::address(1, secret, 1).secret)
        .collect();
    let destroy = json!({ "org": at.org, "secrets": many });
    refused_as_shape(&two, "/v1/vault/destroy", &destroy).await;
    let thousand = json!({ "org": at.org, "secrets": [] });
    assert!(two.a.outcome("/v1/vault/destroy", &thousand).await.is_ok());

    let large = json!({ "org": at.org, "secrets": [], "pad": "x".repeat(1024 * 1024) });
    let (status, answer) = two.a.post("/v1/vault/destroy", &large).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{answer}");
    assert_eq!(answer["cause"], "over 1 MiB");
}
