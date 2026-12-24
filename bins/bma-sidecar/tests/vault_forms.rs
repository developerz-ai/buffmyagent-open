//! The routes slice 104/27 adds, on two replicas over one key store: a sealed form through
//! `seal` and `/v1/exec`, `POST /v1/vault/test` on a candidate and on the active version, and
//! what the test route refuses to run.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_managed::testing::KEY_ID;
use bma_sidecar::testing::*;
use bma_vault::managed::{FieldType, ManagedAddress, ManagedPlain};
use serde_json::{Value, json};

const RULES: &str = r#"[{"kind":"header","name":"x-api-key","template":"{{api_key}}"},
    {"kind":"basic","username":"username","password":"password"}]"#;
const URL: &str = "https://api.example.com/v1/account";

/// Plain words, built at run time: no literal here reads as a credential.
fn words(n: u32) -> Vec<u8> {
    format!("made-up-words-for-a-test-{n:04}").into_bytes()
}

fn sample(now: u64) -> ManagedPlain {
    let (key, pass) = (words(1), words(2));
    let fields: [TestField<'_>; 3] = [
        ("api_key", "API key", FieldType::Token, Some(&key)),
        ("password", "Password", FieldType::Password, Some(&pass)),
        ("username", "User", FieldType::Username, None),
    ];
    form(&fields, RULES, now)
}

/// Seals `plain` at `at` on `on`, not activated: the seal's answer.
async fn seal(two: &TwoReplicas, on: &Sidecar, at: ManagedAddress, plain: &ManagedPlain) -> Value {
    on.outcome("/v1/vault/seal", &two.seal_body(at, plain))
        .await
        .unwrap()
}

fn call(n: u64, now: u64, at: ManagedAddress, sealed: &Value, method: &str, url: &str) -> Value {
    let envelope = sealed_of(sealed).envelope;
    let mut call = managed_exec(n, now, at, &envelope, method, url);
    call["connection"]["fields"] = json!({ "username": "ada" });
    call
}

/// Echoes the key header it received, then a long tail of text.
fn echo(request: &Recorded) -> Vec<Vec<u8>> {
    let key = request.header("x-api-key").unwrap_or("none");
    let body = format!(
        "{{\"account\":\"acme\",\n\"key\":\"{key}\",\"tail\":\"{}\"}}",
        "t".repeat(400)
    );
    reply(
        200,
        &[("content-type", "application/json")],
        body.as_bytes(),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sealed_form_is_placed_by_its_rules_and_scrubbed_from_the_answer() {
    let two = TwoReplicas::new();
    let api = two.upstream("api.example.com", BOUND_IP, echo).await;
    let at = address(1, 7, 1);
    let sealed = seal(&two, &two.a, at, &sample(two.now())).await;
    assert!(sealed["display_sealed"].is_string(), "{sealed}");
    let won = two
        .a
        .outcome(
            "/v1/vault/activate",
            &activate_body(at, &sealed_of(&sealed)),
        )
        .await;
    assert_eq!(won.unwrap()["active"], true);
    let result = two
        .b
        .exec(&call(1, two.now(), at, &sealed, "GET", URL))
        .await;
    assert_eq!(result["status"], "ok", "{result}");
    let sent = api.requests();
    let key = String::from_utf8(words(1)).unwrap();
    assert_eq!(sent[0].header("x-api-key"), Some(key.as_str()));
    assert!(
        sent[0]
            .header("authorization")
            .unwrap()
            .starts_with("Basic ")
    );
    assert!(
        !result.to_string().contains(&key),
        "the key came back: {result}"
    );
    assert_eq!(result["redactions"], 1, "{result}");
    // The last 4 characters of the token field, and of nothing else.
    let body = json!({
        "org": at.org, "secret": at.secret, "version": 1,
        "display_sealed": sealed["display_sealed"],
    });
    let shown = two.b.outcome("/v1/vault/display", &body).await.unwrap();
    assert_eq!(shown, json!({ "fields": { "api_key": "0001" } }));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_test_route_runs_one_get_through_a_candidate_and_nothing_else_does() {
    let two = TwoReplicas::new();
    let api = two.upstream("api.example.com", BOUND_IP, echo).await;
    let at = address(1, 7, 1);
    let sealed = seal(&two, &two.a, at, &sample(two.now())).await;
    // Not activated. The executor every call uses refuses it, on both replicas.
    for (n, replica) in [(1, &two.a), (2, &two.b)] {
        let refused = replica
            .exec(&call(n, two.now(), at, &sealed, "GET", URL))
            .await;
        assert_eq!(refused["code"], "X_SECRET_REVOKED", "{refused}");
    }
    assert_eq!(api.requests().len(), 0);
    // The test route opens it for its one call.
    let test = json!({ "call": call(3, two.now(), at, &sealed, "GET", URL) });
    let answer = two.b.outcome("/v1/vault/test", &test).await.unwrap();
    assert_eq!(answer["status"], 200, "{answer}");
    let summary = answer["summary"].as_str().unwrap();
    assert_eq!(summary.chars().count(), 200);
    assert!(
        summary.contains("[redacted]") && !summary.contains('\n'),
        "{summary}"
    );
    let key = String::from_utf8(words(1)).unwrap();
    assert!(!answer.to_string().contains(&key));
    let keys: Vec<&String> = answer.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["status", "summary"]);
    assert_eq!(api.requests().len(), 1);
    // Its id runs once, in a test or an ordinary call.
    let again = two.b.outcome("/v1/vault/test", &test).await;
    assert_eq!(again, Err("X_BROKER_REQUEST_REPLAYED".to_owned()));
    let again = two.b.exec(&test["call"]).await;
    assert_eq!(again["code"], "X_BROKER_REQUEST_REPLAYED", "{again}");
    // The test left the candidate a candidate: it still opens for no ordinary call.
    let after = two
        .b
        .exec(&call(4, two.now(), at, &sealed, "GET", URL))
        .await;
    assert_eq!(after["code"], "X_SECRET_REVOKED", "{after}");
    // Abandoned, it opens for no test either.
    let gone =
        json!({ "org": at.org, "secret": at.secret, "version": 1, "dk_id": sealed["dk_id"] });
    two.a.outcome("/v1/vault/abandon", &gone).await.unwrap();
    let test = json!({ "call": call(5, two.now(), at, &sealed, "GET", URL) });
    let refused = two.b.outcome("/v1/vault/test", &test).await;
    assert_eq!(refused, Err("X_SECRET_REVOKED".to_owned()));
    assert_eq!(api.requests().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_form_that_writes_into_the_body_says_why_it_has_no_test() {
    let two = TwoReplicas::new();
    let api = two.upstream("api.example.com", BOUND_IP, echo).await;
    let at = address(1, 7, 1);
    let password = words(1);
    let fields: [TestField<'_>; 2] = [
        ("password", "Password", FieldType::Password, Some(&password)),
        ("username", "User", FieldType::Username, None),
    ];
    let rules = r#"[{"kind":"json_body","pointer":"/password","template":"{{password}}"}]"#;
    let sealed = seal(&two, &two.a, at, &form(&fields, rules, two.now())).await;
    let test = json!({ "call": call(3, two.now(), at, &sealed, "GET", URL) });
    let (_, answer) = two.a.post("/v1/vault/test", &test).await;
    assert_eq!(answer["code"], "X_BROKER_REQUEST_INVALID", "{answer}");
    assert_eq!(answer["meta"]["position"], "json:/password", "{answer}");
    let cause = answer["cause"].as_str().unwrap();
    assert!(cause.contains("request body"), "{answer}");
    assert!(api.requests().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_test_route_runs_nothing_but_a_get_of_a_path_through_one_item() {
    let two = TwoReplicas::new();
    let api = two.upstream("api.example.com", BOUND_IP, echo).await;
    let at = address(1, 7, 1);
    let sealed = seal(&two, &two.a, at, &sample(two.now())).await;
    let good = || call(1, two.now(), at, &sealed, "GET", URL);
    let edit = |change: &dyn Fn(&mut Value)| {
        let mut call = good();
        change(&mut call);
        call
    };
    let narrow: Vec<(&str, Value)> = vec![
        ("a POST", call(1, two.now(), at, &sealed, "POST", URL)),
        ("a DELETE", call(1, two.now(), at, &sealed, "DELETE", URL)),
        (
            "a query",
            call(1, two.now(), at, &sealed, "GET", &format!("{URL}?all=1")),
        ),
        (
            "a header",
            edit(&|c| c["request"]["headers"] = json!([["x-http-method-override", "DELETE"]])),
        ),
        ("a body", with_body(good(), b"{}")),
        (
            "another kind",
            edit(&|c| c["connection"]["kind"] = json!("mcp_http")),
        ),
        ("no item", edit(&|c| c["items"] = json!([]))),
        (
            "a second item",
            edit(&|c| {
                let again = c["items"][0].clone();
                c["items"].as_array_mut().unwrap().push(again);
            }),
        ),
        (
            "a fallback",
            edit(&|c| {
                c["connection"]["secret"]["fallback"] =
                    json!([{ "reference": "bma://other", "item": address(1, 8, 1).secret }]);
            }),
        ),
        (
            "no secret",
            edit(&|c| c["connection"]["secret"] = Value::Null),
        ),
        ("an approval", edit(&|c| c["approval"] = json!({ "v": 1 }))),
    ];
    for (what, call) in narrow {
        let refused = two
            .a
            .outcome("/v1/vault/test", &json!({ "call": call }))
            .await;
        assert_eq!(
            refused,
            Err("X_BROKER_REQUEST_INVALID".to_owned()),
            "{what}"
        );
    }
    // A body that is not `{ call }`, strictly.
    let (status, _) = two
        .a
        .post(
            "/v1/vault/test",
            &json!({ "call": good(), "candidate": true }),
        )
        .await;
    assert_eq!(status, http::StatusCode::BAD_REQUEST);
    assert_eq!(api.requests().len(), 0, "a refused test reached the host");
    // Another host than the sealed one: the executor's own binding check refuses it.
    let mut elsewhere = call(
        1,
        two.now(),
        at,
        &sealed,
        "GET",
        "https://api.example.net/v1/account",
    );
    elsewhere["connection"]["hosts"] = json!(["api.example.com"]);
    let refused = two
        .a
        .outcome("/v1/vault/test", &json!({ "call": elsewhere }))
        .await;
    assert_eq!(refused, Err("X_HOST_NOT_BOUND".to_owned()));
    let _ = KEY_ID;
}
