//! The managed vault's routes on two replicas over one key store: each route's answer, and what
//! each refuses. The app here is hostile only in that it sends what it likes with the bearer.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::body::Body;
use bma_keysvc::KeyService;
use bma_managed::testing::KEY_ID;
use bma_sidecar::metrics_router;
use bma_sidecar::testing::*;
use bma_vault::managed::{DkId, SignedCertificate};
use http::{Request, StatusCode};
use serde_json::{Value, json};

const VALUE: &[u8] = b"not-a-real-token-0001";
const NEXT: &[u8] = b"not-a-real-token-0002";

fn code(answer: Result<Value, String>) -> String {
    answer.unwrap_err()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_key_route_serves_a_certificate_the_offline_root_signed() {
    let two = TwoReplicas::new();
    let (status, answer) = two.b.get("/v1/key").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer["status"], "ok", "{answer}");
    let signed = SignedCertificate::from_json_text(&answer["result"].to_string()).unwrap();
    let key = signed
        .verify(&two.world.root.public_key(), two.now())
        .unwrap();
    assert_eq!(key.key_id(), KEY_ID);
    // No bearer, no certificate: the route sits behind the same guard as the rest.
    let bare = Request::get("/v1/key").body(Body::empty()).unwrap();
    assert_eq!(two.b.send(bare).await.0, StatusCode::UNAUTHORIZED);
}

/// `x-cases` of the route in the contract: the application reads the same list from its copy of the contract.
#[tokio::test(flavor = "multi_thread")]
async fn a_seal_request_is_answered_by_who_made_the_entry_and_who_posts_it() {
    let contract = include_str!("../../../proto/sidecar.v1.openapi.json");
    let contract: Value = serde_json::from_str(contract).unwrap();
    let cases = &contract["paths"]["/v1/vault/seal"]["post"]["x-cases"];
    assert_eq!(cases.as_array().unwrap().len(), 4);
    let two = TwoReplicas::new();
    for (secret, case) in (1..).zip(cases.as_array().unwrap()) {
        let mut made = plain(VALUE, two.now());
        made.entered_by = case["entry_entered_by"].as_str().unwrap().to_owned();
        let mut body = two.seal_body(address(1, secret, 1), &made);
        if let Some(person) = case.get("entered_by") {
            body["entered_by"] = person.clone();
        }
        let refused = two.a.outcome("/v1/vault/seal", &body).await.err();
        assert_eq!(json!(refused), case["code"], "{}", case["name"]);
    }
    // Not a person at all: a body that does not parse.
    let mut body = two.seal_body(address(1, 9, 1), &plain(VALUE, two.now()));
    for other in ["someone", "0192F0C0-4444-7000-8000-000000000004", ""] {
        body["entered_by"] = json!(other);
        let (status, answer) = two.a.post("/v1/vault/seal", &body).await;
        assert_eq!(
            (status, &answer["cause"]),
            (StatusCode::BAD_REQUEST, &json!("shape"))
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn seal_then_activate_and_what_each_refuses() {
    let two = TwoReplicas::new();
    let (v1, v2) = (address(1, 7, 1), address(1, 7, 2));
    let body = two.seal_body(v1, &plain(VALUE, two.now()));
    let sealed = two.a.outcome("/v1/vault/seal", &body).await.unwrap();
    assert_eq!(sealed["version"], 1);
    assert_eq!(sealed["dk_id"].as_str().unwrap().len(), 32);
    assert_eq!(sealed["aad_sha256"].as_str().unwrap().len(), 64);
    assert!(!sealed.to_string().contains("not-a-real"), "{sealed}");
    // The same entry again, on the other replica: it seals once.
    let replayed = two.b.outcome("/v1/vault/seal", &body).await;
    assert_eq!(code(replayed), "X_BROKER_REQUEST_REPLAYED");
    // An entry relabelled for another version, an unknown entry key, a carry, a stray field.
    let entry = two.seal_body(v1, &plain(VALUE, two.now()));
    let mut relabelled = entry.clone();
    relabelled["version"] = json!(2);
    let refused = two.a.outcome("/v1/vault/seal", &relabelled).await;
    assert_eq!(code(refused), "X_SECRET_DECRYPT_FAILED");
    let mut other_key = entry.clone();
    other_key["key_id"] = json!("entry-of-the-app");
    let refused = two.a.outcome("/v1/vault/seal", &other_key).await;
    assert_eq!(code(refused), "X_SECRET_ENTRY_KEY_STALE");
    // A carry adds a field to the active version before: version 1 has none (slice 27).
    let mut carried = entry.clone();
    carried["carry"] = json!({ "envelope": "AAAA" });
    let refused = two.a.outcome("/v1/vault/seal", &carried).await;
    assert_eq!(code(refused), "X_SECRET_VERSION_CONFLICT");
    let mut stray = entry.clone();
    stray["hosts"] = json!(["attacker.example.com"]);
    let (status, answer) = two.a.post("/v1/vault/seal", &stray).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(answer["cause"], "shape");

    // Nothing is active until activate; then every replica reads the same pointer.
    let path = format!("/v1/vault/active?org={}&secret={}", v1.org, v1.secret);
    assert_eq!(two.b.get(&path).await.1["result"]["pointer"], Value::Null);
    let sealed = sealed_of(&sealed);
    let mut wrong = activate_body(v1, &sealed);
    wrong["expected"] = json!(1);
    let lost = two.a.outcome("/v1/vault/activate", &wrong).await.unwrap();
    assert_eq!(lost, json!({ "active": false }));
    for replica in [&two.a, &two.b] {
        let body = activate_body(v1, &sealed);
        let won = replica.outcome("/v1/vault/activate", &body).await.unwrap();
        assert_eq!(won["active"], true, "the same answer on a repeat");
        assert_eq!(won["pointer"]["version"], 1);
        assert_eq!(won["pointer"]["state"], "active");
    }
    let pointer = two.b.get(&path).await.1["result"]["pointer"].clone();
    assert_eq!(pointer["dk_id"], sealed.dk_id.to_hex());
    // An envelope the sidecar did not seal under that candidate never activates.
    let next = two.seal(&two.a, v2, &plain(NEXT, two.now())).await;
    let mut forged = activate_body(v2, &next);
    forged["envelope"] = json!(b64(&sealed.envelope));
    let refused = two.a.outcome("/v1/vault/activate", &forged).await;
    assert_eq!(code(refused), "X_SECRET_DECRYPT_FAILED");
    let (status, _) = two.a.post("/v1/vault/active", &json!({})).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test(flavor = "multi_thread")]
async fn abandon_fences_a_candidate_on_every_replica() {
    let two = TwoReplicas::new();
    let (v1, v2) = (address(1, 7, 1), address(1, 7, 2));
    let first = two.seal_active(&two.a, v1, &plain(VALUE, two.now())).await;
    let second = two.seal(&two.a, v2, &plain(NEXT, two.now())).await;
    let body = |at: bma_vault::managed::ManagedAddress, dk_id: &DkId| {
        json!({
            "org": at.org, "secret": at.secret, "version": at.version, "dk_id": dk_id.to_hex()
        })
    };
    let active = two
        .b
        .outcome("/v1/vault/abandon", &body(v1, &first.dk_id))
        .await;
    assert_eq!(active.unwrap(), json!({ "result": "active" }));
    for replica in [&two.b, &two.a] {
        let gone = replica
            .outcome("/v1/vault/abandon", &body(v2, &second.dk_id))
            .await;
        assert_eq!(gone.unwrap(), json!({ "result": "abandoned" }));
    }
    let lost = two
        .a
        .outcome("/v1/vault/activate", &activate_body(v2, &second))
        .await;
    assert_eq!(lost.unwrap(), json!({ "active": false }));
    // The active candidate named at another version: refused, nothing changed.
    let refused = two
        .a
        .outcome("/v1/vault/abandon", &body(v2, &first.dk_id))
        .await;
    assert_eq!(code(refused), "X_SECRET_VERSION_CONFLICT");
    let mut malformed = body(v2, &second.dk_id);
    malformed["dk_id"] = json!("not-hex");
    let refused = two.a.outcome("/v1/vault/abandon", &malformed).await;
    assert_eq!(code(refused), "X_BROKER_REQUEST_INVALID");
}

#[tokio::test(flavor = "multi_thread")]
async fn destroy_rotate_and_sweep() {
    let two = TwoReplicas::new();
    let (first, second) = (address(1, 7, 1), address(1, 8, 1));
    two.seal_active(&two.a, first, &plain(VALUE, two.now()))
        .await;
    two.seal_active(&two.a, second, &plain(NEXT, two.now()))
        .await;
    let org = json!({ "org": first.org });
    let rotated = two.b.outcome("/v1/vault/rotate-org", &org).await.unwrap();
    assert_eq!(
        rotated,
        json!({ "rewrapped": 2, "unreadable": 0, "complete": true })
    );
    // One rotation per org per 5 minutes, whichever replica is asked (review round 2, A8).
    let again = two.a.outcome("/v1/vault/rotate-org", &org).await;
    assert_eq!(code(again), "X_HELPER_BUSY");
    let unknown = json!({ "org": address(9, 1, 1).org });
    let refused = two.b.outcome("/v1/vault/rotate-org", &unknown).await;
    assert_eq!(code(refused), "X_SECRET_NOT_FOUND");

    // A candidate nobody activates is swept after ten minutes; the active keys stay.
    two.seal(&two.a, address(1, 7, 2), &plain(NEXT, two.now()))
        .await;
    two.world.clock.advance(601);
    // A sweep names its org: every org at once is the timer's, under its lease.
    for unnamed in [json!({}), json!({ "org": null })] {
        let (status, answer) = two.b.post("/v1/vault/sweep", &unnamed).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
        assert_eq!(answer["cause"], "shape");
    }
    let elsewhere = json!({ "org": address(9, 1, 1).org });
    let none = two.b.outcome("/v1/vault/sweep", &elsewhere).await.unwrap();
    assert_eq!(none["data_keys"], 0, "another org's sweep");
    let swept = two.b.outcome("/v1/vault/sweep", &org).await.unwrap();
    assert_eq!(swept["data_keys"], 1, "{swept}");
    let again = two.a.outcome("/v1/vault/sweep", &org).await.unwrap();
    assert_eq!(again["data_keys"], 0);

    let one = json!({ "org": first.org, "secrets": [first.secret] });
    for expected in [1, 0] {
        let destroyed = two.a.outcome("/v1/vault/destroy", &one).await.unwrap();
        let answer = json!({
            "destroyed": expected, "processed": 1, "complete": true, "next": null
        });
        assert_eq!(destroyed, answer, "idempotent");
    }
    let path = format!("/v1/vault/active?org={}&secret={}", first.org, first.secret);
    assert_eq!(
        two.b.get(&path).await.1["result"]["pointer"]["state"],
        "destroyed"
    );
    for both in [
        json!({ "org": first.org, "secrets": [first.secret], "org_deleted": true }),
        json!({ "org": first.org }),
        json!({ "org": first.org, "secrets": [first.secret], "after": "x" }),
    ] {
        let refused = two.a.outcome("/v1/vault/destroy", &both).await;
        assert_eq!(code(refused), "X_BROKER_REQUEST_INVALID");
    }
    let whole = json!({ "org": first.org, "org_deleted": true });
    let destroyed = two.b.outcome("/v1/vault/destroy", &whole).await.unwrap();
    let answer = json!({ "destroyed": 1, "processed": 2, "complete": true, "next": null });
    assert_eq!(destroyed, answer);
    let org_keys = KeyService::list(two.a.keys.as_ref(), "orgkeys/").unwrap();
    assert!(org_keys.is_empty(), "the org key is gone");
}

#[tokio::test(flavor = "multi_thread")]
async fn readyz_follows_the_key_service_and_metrics_count_the_vault() {
    let two = TwoReplicas::new();
    two.seal_active(&two.a, address(1, 7, 1), &plain(VALUE, two.now()))
        .await;
    let ready = Request::get("/readyz").body(Body::empty()).unwrap();
    assert_eq!(two.a.send(ready).await.0, StatusCode::OK);
    // The key service stops answering for a replica that has not asked yet.
    two.b.keys.fail_after(0);
    let ready = Request::get("/readyz").body(Body::empty()).unwrap();
    let (status, body) = two.b.send(ready).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        body,
        json!({ "code": "X_SECRET_SOURCE_UNAVAILABLE", "cause": "key service" })
    );
    let org = json!({ "org": address(1, 7, 1).org });
    let down = two.b.outcome("/v1/vault/sweep", &org).await;
    assert_eq!(code(down), "X_SECRET_SOURCE_UNAVAILABLE");

    let scrape = Request::get("/metrics").body(Body::empty()).unwrap();
    let router = metrics_router(two.a.state.clone());
    let response = tower::ServiceExt::oneshot(router, scrape).await.unwrap();
    let text = http_body_util::BodyExt::collect(response.into_body())
        .await
        .unwrap()
        .to_bytes();
    let text = String::from_utf8(text.to_vec()).unwrap();
    assert!(text.contains("bma_sidecar_vault_seals_total 1"), "{text}");
    assert!(
        text.contains("bma_sidecar_vault_activations_total 1"),
        "{text}"
    );
    assert!(
        text.contains("bma_sidecar_vault_unwrap_rate_limited_total 0"),
        "{text}"
    );
    assert!(
        text.contains("route=\"vault_seal\",kind=\"none\",code=\"ok\""),
        "{text}"
    );
    let org = address(1, 7, 1).org.to_string();
    assert!(!text.contains(&org), "an org id in metrics");
}

/// Review round 2 (B8): the app can compute the id of an OAuth custody slot. The vault's routes
/// refuse it, so the app cannot seal over a token set, activate its own candidate there (which
/// would retire the custody's keys) or destroy it.
#[tokio::test(flavor = "multi_thread")]
async fn the_vault_routes_refuse_the_id_of_a_custody_slot() {
    let two = TwoReplicas::new();
    let org = address(1, 0, 1).org;
    let slot = bma_managed::TokenSlot::from_digest(org, [9; 16]);
    let at = bma_vault::managed::ManagedAddress {
        org,
        secret: slot.secret(),
        version: 1,
    };
    let seal = two.seal_body(at, &plain(VALUE, two.now()));
    let refused = two.a.outcome("/v1/vault/seal", &seal).await;
    assert_eq!(code(refused), "X_SECRET_REFERENCE_INVALID");
    let destroy = json!({ "org": org, "secrets": [slot.secret()] });
    let refused = two.a.outcome("/v1/vault/destroy", &destroy).await;
    assert_eq!(code(refused), "X_SECRET_REFERENCE_INVALID");
    let dk = "0".repeat(32);
    let abandon = json!({ "org": org, "secret": slot.secret(), "version": 1, "dk_id": dk });
    let refused = two.a.outcome("/v1/vault/abandon", &abandon).await;
    assert_eq!(code(refused), "X_SECRET_REFERENCE_INVALID");
    let path = format!("/v1/vault/active?org={org}&secret={}", slot.secret());
    assert_eq!(two.b.get(&path).await.1["result"]["pointer"], Value::Null);
}
