//! A call through a managed secret, end to end on two replicas: the value reaches only its bound
//! host, an echo of it is redacted, and from the pointer's swap no replica opens the old
//! envelope, whatever the app sends.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_keysvc::fake::Op;
use bma_sidecar::testing::*;
use serde_json::{Value, json};

const VALUE: &str = "not-a-real-token-0001";
const NEXT: &str = "not-a-real-token-0002";
const URL: &str = "https://api.example.com/v1/me";

/// Answers with the authorization it got: an upstream that echoes the credential.
fn echo(request: &Recorded) -> Vec<Vec<u8>> {
    let seen = request.header("authorization").unwrap_or("none").to_owned();
    reply(200, &[("content-type", "text/plain")], seen.as_bytes())
}

fn body_text(result: &Value) -> String {
    use base64::Engine;
    let inline = result["body"]["inline_b64"].as_str().unwrap_or_default();
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(inline)
        .unwrap();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_value_reaches_its_bound_host_only_and_an_echo_is_redacted() {
    let two = TwoReplicas::new();
    let api = two.upstream("api.example.com", BOUND_IP, echo).await;
    let other = two.upstream("other.example.com", OTHER_IP, echo).await;
    let at = address(1, 7, 1);
    let sealed = two
        .seal_active(&two.a, at, &plain(VALUE.as_bytes(), two.now()))
        .await;
    // Sealed on A, used on B: any replica serves any call.
    let result = two
        .b
        .exec(&managed_exec(
            1,
            two.now(),
            at,
            &sealed.envelope,
            "GET",
            URL,
        ))
        .await;
    assert_eq!(result["status"], "ok", "{result}");
    let sent = api.requests();
    let bearer = format!("Bearer {VALUE}");
    assert_eq!(sent[0].header("authorization"), Some(bearer.as_str()));
    let answer = result.to_string();
    assert!(
        !answer.contains(VALUE) && !body_text(&result).contains(VALUE),
        "{answer}"
    );
    assert!(
        body_text(&result).contains("[redacted]"),
        "{}",
        body_text(&result)
    );
    assert!(result["flags"].to_string().contains("redacted"), "{result}");

    // The same envelope toward another host: the row cannot widen the sealed binding.
    let elsewhere = "https://other.example.com/v1/me";
    let mut moved = managed_exec(2, two.now(), at, &sealed.envelope, "GET", elsewhere);
    let refused = two.a.exec(&moved).await;
    assert_eq!(refused["code"], "X_SECRET_BINDING_MISMATCH", "{refused}");
    moved["connection"]["hosts"] = json!(["api.example.com"]);
    moved["id"] = managed_exec(3, two.now(), at, &sealed.envelope, "GET", URL)["id"].clone();
    let refused = two.a.exec(&moved).await;
    assert_eq!(refused["status"], "refused", "{refused}");
    assert!(
        other.requests().is_empty(),
        "the value left for another host"
    );

    // What came with a managed item beside its envelope is not read.
    let mut dressed = managed_exec(4, two.now(), at, &sealed.envelope, "GET", URL);
    dressed["items"][0]["wrap"] = json!(b64(b"a wrapped key of the app's own"));
    dressed["items"][0]["signer"] = json!(b64(&[4u8; 65]));
    dressed["items"][0]["signature"] = json!(b64(b"sig"));
    assert_eq!(two.a.exec(&dressed).await["status"], "ok");
    // A field that would lower the gates is not part of the message at all.
    let mut stripped = managed_exec(5, two.now(), at, &sealed.envelope, "GET", URL);
    stripped["items"][0]["signed_gates"] = Value::Null;
    let (status, answer) = two.a.post("/v1/exec", &stripped).await;
    assert_eq!(
        (status.as_u16(), answer["cause"].as_str()),
        (400, Some("shape"))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_retired_envelope_opens_on_no_replica_whatever_the_app_says() {
    let two = TwoReplicas::new();
    let api = two.upstream("api.example.com", BOUND_IP, echo).await;
    let (v1, v2) = (address(1, 7, 1), address(1, 7, 2));
    let old = two
        .seal_active(&two.a, v1, &plain(VALUE.as_bytes(), two.now()))
        .await;
    // Both replicas are warm: each has just used version 1.
    for (n, replica) in [(1, &two.a), (2, &two.b)] {
        let result = replica
            .exec(&managed_exec(n, two.now(), v1, &old.envelope, "GET", URL))
            .await;
        assert_eq!(result["status"], "ok", "{result}");
    }
    // A candidate that is not active opens nowhere; the app's eviction call is never sent.
    let new = two
        .seal(&two.b, v2, &plain(NEXT.as_bytes(), two.now()))
        .await;
    let early = two
        .a
        .exec(&managed_exec(3, two.now(), v2, &new.envelope, "GET", URL))
        .await;
    assert_eq!(early["code"], "X_SECRET_REVOKED", "{early}");
    let won = two
        .b
        .outcome("/v1/vault/activate", &activate_body(v2, &new))
        .await;
    assert_eq!(won.unwrap()["active"], true);
    for (n, replica) in [(4, &two.a), (5, &two.b)] {
        // The app still calls version 1 current: the pointer decides.
        let result = replica
            .exec(&managed_exec(n, two.now(), v1, &old.envelope, "GET", URL))
            .await;
        assert_eq!(
            result["code"], "X_SECRET_REVOKED",
            "{}: {result}",
            replica.name
        );
        assert_eq!(result["status"], "refused");
        let result = replica
            .exec(&managed_exec(
                n + 10,
                two.now(),
                v2,
                &new.envelope,
                "GET",
                URL,
            ))
            .await;
        assert_eq!(result["status"], "ok", "{}: {result}", replica.name);
    }
    // Version 1's envelope labelled as version 2 opens under nothing.
    let mut relabelled = managed_exec(20, two.now(), v2, &old.envelope, "GET", URL);
    relabelled["items"][0]["version"] = json!(2);
    let refused = two.a.exec(&relabelled).await;
    assert_eq!(refused["code"], "X_SECRET_DECRYPT_FAILED", "{refused}");
    // Another org's id over the same envelope.
    let theirs = address(2, 7, 2);
    let refused = two
        .a
        .exec(&managed_exec(
            21,
            two.now(),
            theirs,
            &new.envelope,
            "GET",
            URL,
        ))
        .await;
    assert_eq!(refused["code"], "X_SECRET_DECRYPT_FAILED", "{refused}");
    let sent = api.requests().len();

    let destroy = json!({ "org": v2.org, "secrets": [v2.secret] });
    two.a.outcome("/v1/vault/destroy", &destroy).await.unwrap();
    for (n, replica) in [(30, &two.a), (31, &two.b)] {
        let result = replica
            .exec(&managed_exec(n, two.now(), v2, &new.envelope, "GET", URL))
            .await;
        assert_eq!(
            result["code"], "X_SECRET_REVOKED",
            "{}: {result}",
            replica.name
        );
    }
    assert_eq!(api.requests().len(), sent, "a destroyed secret was sent");
}

#[tokio::test(flavor = "multi_thread")]
async fn every_call_reads_the_pointer_and_evict_drops_the_cached_data_key() {
    let two = TwoReplicas::new();
    let _api = two.upstream("api.example.com", BOUND_IP, echo).await;
    let at = address(1, 7, 1);
    let sealed = two
        .seal_active(&two.a, at, &plain(VALUE.as_bytes(), two.now()))
        .await;
    let call = |n| managed_exec(n, two.now(), at, &sealed.envelope, "GET", URL);
    assert_eq!(two.b.exec(&call(1)).await["status"], "ok");
    two.b.keys.reset_counts();
    assert_eq!(two.b.exec(&call(2)).await["status"], "ok");
    let pointer_reads =
        two.b.keys.count(Op::Get, "active/") + two.b.keys.count(Op::GetIfChanged, "active/");
    assert_eq!(pointer_reads, 1, "one conditional pointer read per call");
    assert_eq!(
        two.b.keys.count(Op::Get, "dk/"),
        0,
        "the data key came from memory"
    );
    let evict = json!({ "org": at.org, "item_ids": [at.secret] });
    let (status, _) = two.b.post("/v1/evict", &evict).await;
    assert_eq!(status.as_u16(), 204);
    assert_eq!(two.b.exec(&call(3)).await["status"], "ok");
    assert_eq!(
        two.b.keys.count(Op::Get, "dk/"),
        1,
        "read again after the evict"
    );
}
