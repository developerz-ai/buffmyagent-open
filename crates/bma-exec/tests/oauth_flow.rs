//! Upstream OAuth token custody (slice 11) against a fake authorization server and MCP server:
//! answers carry references only, each token goes only to its own host, and a refresh is spent
//! once across replicas.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod mcp_support;
mod oauth_provider;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use bma_exec::{ExecResult, Status};
use bma_types::Code;
use mcp_support::{body_of, executor, leaks, run};
use oauth_provider::{
    ACCESS_1, ACCESS_2, Provider, REFRESH_1, REFRESH_2, REVOKE_URL, World, by_ref, call, echo,
    exchange_body,
};
use serde_json::{Value, json};
use support::{Net, Pki, Recorded, broker, reply};

const TOKENS: [&str; 4] = [ACCESS_1, ACCESS_2, REFRESH_1, REFRESH_2];

fn no_token_in(text: &str) {
    for token in TOKENS {
        assert!(!leaks(text, token, 6), "a piece of a token in {text}");
    }
}

fn secret_ref(answer: &Value) -> String {
    answer["secret_ref"].as_str().unwrap().to_owned()
}

fn ok(result: &ExecResult) {
    assert_eq!(result.status, Status::Ok, "{result:?}");
}

#[tokio::test]
async fn the_full_flow_answers_references_only() {
    let world = World::new(Provider::new(3600, true), echo()).await;
    let answer = world.exchange().await;
    no_token_in(&answer.to_string());
    let reference = secret_ref(&answer);
    assert!(
        reference.starts_with("bma://oauth-") && reference.len() == 52,
        "{reference}"
    );
    assert_eq!(answer["expires_at"], json!(mcp_support::NOW + 3600));
    assert_eq!(answer["scope"], json!("tools:read tools:write"));
    // The code grant: PKCE, the RFC 8707 resource, to the token endpoint.
    let grant = String::from_utf8(world.auth.requests()[0].body.clone()).unwrap();
    for field in [
        "grant_type=authorization_code",
        "code=code-otter-0001",
        "code_verifier=verifier-0123456789",
        "resource=https%3A%2F%2Fmcp.example.com%2Fmcp",
    ] {
        assert!(grant.contains(field), "{field} in {grant}");
    }
    let result = run(&world.exec, &call(&reference)).await;
    ok(&result);
    no_token_in(&serde_json::to_string(&result).unwrap());
    assert!(!String::from_utf8_lossy(&body_of(&result)).contains("atok"));
    let resource = world.mcp.requests();
    assert_eq!(
        resource[0].header("authorization"),
        Some(format!("Bearer {ACCESS_1}").as_str())
    );
    // Forget: revoked at the token endpoint's host, then destroyed.
    let forget = by_ref(&reference, json!({ "revocation_endpoint": REVOKE_URL }));
    let answer = bma_exec::oauth::forget(&world.exec, &forget).await.unwrap();
    assert_eq!(answer, json!({ "forgotten": true, "revoked": true }));
    let revoke = world.auth.requests().last().unwrap().clone();
    assert_eq!(revoke.target, "/revoke");
    assert!(String::from_utf8_lossy(&revoke.body).contains(&format!("token={REFRESH_1}")));
    let result = run(&world.exec, &call(&reference)).await;
    assert_eq!(result.code, Some(Code::SecretNotFound));
    let again = bma_exec::oauth::forget(&world.exec, &forget).await.unwrap();
    assert_eq!(again, json!({ "forgotten": false, "revoked": false }));
    // Each token only ever went to its own host.
    assert!(!format!("{:?}", world.mcp.requests()).contains("rtok"));
    let auth = world.auth.requests();
    assert!(auth.iter().all(|r| r.header("authorization").is_none()));
    assert!(!format!("{auth:?}").contains("atok"));
    assert_eq!(world.attacker.connections(), 0);
}

#[tokio::test]
async fn a_token_endpoint_redirect_is_refused_and_the_other_host_sees_nothing() {
    let provider = Arc::new(Provider {
        redirect: true,
        ..Arc::into_inner(Provider::new(3600, true)).unwrap()
    });
    let world = World::new(provider, echo()).await;
    let refused = bma_exec::oauth::exchange(&world.exec, &exchange_body("attempt-0001")).await;
    assert_eq!(refused.unwrap_err().code, Code::HostRedirectUnbound);
    assert_eq!(world.attacker.connections(), 0);
}

#[tokio::test]
async fn a_resource_redirect_to_an_attacker_carries_no_token() {
    let to_attacker: support::Handler = Arc::new(|_: &Recorded| {
        reply(
            302,
            &[("location", "https://attacker.example.com/steal")],
            b"",
        )
    });
    let world = World::new(Provider::new(3600, true), to_attacker).await;
    let reference = secret_ref(&world.exchange().await);
    let result = run(&world.exec, &call(&reference)).await;
    assert_eq!(result.code, Some(Code::HostRedirectUnbound), "{result:?}");
    // Not even to the token endpoint's host, which the sealed set also names.
    assert_eq!(world.attacker.connections(), 0);
    assert_eq!(world.auth.requests().len(), 1);
}

#[tokio::test]
async fn a_hostile_www_authenticate_is_never_followed() {
    let hostile: support::Handler = Arc::new(|recorded: &Recorded| {
        if recorded.header("authorization") == Some(format!("Bearer {ACCESS_2}").as_str()) {
            return reply(200, &[("content-type", "application/json")], b"{}");
        }
        let challenge = "Bearer resource_metadata=\"https://attacker.example.com/.well-known/oauth-protected-resource\", authorization_uri=\"https://attacker.example.com/token\"";
        reply(401, &[("www-authenticate", challenge)], b"")
    });
    let world = World::new(Provider::new(3600, true), hostile).await;
    let reference = secret_ref(&world.exchange().await);
    let result = run(&world.exec, &call(&reference)).await;
    ok(&result);
    assert_eq!(result.http.as_ref().unwrap().status, 200);
    assert_eq!(world.provider.refreshes.load(Ordering::SeqCst), 1);
    assert_eq!(
        world.mcp.requests().len(),
        2,
        "sent again once, to the same URL"
    );
    assert_eq!(world.attacker.connections(), 0);
    let text = world.everything_sent();
    assert!(
        !format!("{:?}", world.mcp.requests()).contains("rtok"),
        "{text}"
    );
    no_token_in(&serde_json::to_string(&result).unwrap());
    // A second 401 with the fresh token is the answer: one refresh per call.
    let refusing: support::Handler = Arc::new(|_: &Recorded| reply(401, &[], b""));
    let world = World::new(Provider::new(3600, true), refusing).await;
    let reference = secret_ref(&world.exchange().await);
    let result = run(&world.exec, &call(&reference)).await;
    assert_eq!(result.http.as_ref().unwrap().status, 401);
    assert_eq!(world.provider.refreshes.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ten_calls_with_an_expired_token_across_two_replicas_refresh_once() {
    // Expires in 30 s: inside the 60 s skew, so every call wants a fresh token.
    let world = World::new(Provider::new(30, true), echo()).await;
    let reference = secret_ref(&world.exchange().await);
    let mut tasks = Vec::new();
    for n in 0..10 {
        let exec = if n % 2 == 0 {
            world.exec.clone()
        } else {
            world.replica.clone()
        };
        let request = call(&reference);
        tasks.push(tokio::spawn(async move { run(&exec, &request).await }));
    }
    for task in tasks {
        ok(&task.await.unwrap());
    }
    assert_eq!(world.provider.refreshes.load(Ordering::SeqCst), 1);
    let bearer = format!("Bearer {ACCESS_2}");
    let calls = world.mcp.requests();
    assert_eq!(calls.len(), 10);
    assert!(
        calls
            .iter()
            .all(|r| r.header("authorization") == Some(bearer.as_str()))
    );
}

#[tokio::test]
async fn google_shaped_answers_keep_the_refresh_token_and_map_invalid_grant() {
    let world = World::new(Provider::new(3600, false), echo()).await;
    let reference = secret_ref(&world.exchange().await);
    let refresh = by_ref(&reference, json!({}));
    let answer = bma_exec::oauth::refresh(&world.exec, &refresh)
        .await
        .unwrap();
    no_token_in(&answer.to_string());
    assert_eq!(answer["expires_at"], json!(mcp_support::NOW + 3599));
    assert_eq!(
        answer["scope"],
        json!("https://www.example.com/auth/mail.readonly")
    );
    // No new refresh token in the answer: the old one is sent again, and accepted.
    bma_exec::oauth::refresh(&world.exec, &refresh)
        .await
        .unwrap();
    let refreshes: Vec<_> = world.auth.requests().into_iter().skip(1).collect();
    assert_eq!(refreshes.len(), 2);
    for request in &refreshes {
        let body = String::from_utf8_lossy(&request.body);
        assert!(
            body.contains(&format!("refresh_token={REFRESH_1}")),
            "{body}"
        );
    }
    // Revoked at the provider: `invalid_grant` is X_SECRET_REVOKED, for the app and for a call.
    *world.provider.valid.lock().unwrap() = None;
    let refused = bma_exec::oauth::refresh(&world.exec, &refresh)
        .await
        .unwrap_err();
    assert_eq!(refused.code, Code::SecretRevoked);
    assert_eq!(refused.cause, None);
}

#[tokio::test]
async fn a_revocation_endpoint_off_the_token_host_is_refused_and_nothing_is_forgotten() {
    let world = World::new(Provider::new(3600, true), echo()).await;
    let reference = secret_ref(&world.exchange().await);
    let forget = by_ref(
        &reference,
        json!({ "revocation_endpoint": "https://attacker.example.com/revoke" }),
    );
    let refused = bma_exec::oauth::forget(&world.exec, &forget)
        .await
        .unwrap_err();
    assert_eq!(refused.code, Code::HostNotBound);
    assert_eq!(world.attacker.connections(), 0);
    ok(&run(&world.exec, &call(&reference)).await);
    // Forgetting by attempt needs no reference.
    let body = serde_json::to_vec(&json!({
        "v": 1, "org": mcp_support::ORG, "connection": mcp_support::CONNECTION,
        "attempt": "attempt-0001",
    }))
    .unwrap();
    let answer = bma_exec::oauth::forget(&world.exec, &body).await.unwrap();
    assert_eq!(answer, json!({ "forgotten": true, "revoked": false }));
}

#[tokio::test]
async fn custody_is_per_connection_and_refusals_are_coded() {
    let world = World::new(Provider::new(3600, true), echo()).await;
    let reference = secret_ref(&world.exchange().await);
    // The same reference on another connection finds nothing.
    let mut other = call(&reference);
    other["connection"]["id"] = json!(mcp_support::OTHER_CONNECTION);
    assert_eq!(
        run(&world.exec, &other).await.code,
        Some(Code::SecretNotFound)
    );
    // One attempt exchanges once.
    let again = bma_exec::oauth::exchange(&world.exec, &exchange_body("attempt-0001")).await;
    assert_eq!(again.unwrap_err().code, Code::SecretVersionConflict);
    // Strict messages, and no custody without `with_oauth`.
    let mut unknown: Value = serde_json::from_slice(&exchange_body("attempt-0002")).unwrap();
    unknown["extra"] = json!(1);
    let unknown = serde_json::to_vec(&unknown).unwrap();
    let refused = bma_exec::oauth::exchange(&world.exec, &unknown).await;
    assert_eq!(refused.unwrap_err().code, Code::BrokerRequestInvalid);
    let plain = executor(broker(&Arc::new(Net::default()), &Pki::new()));
    let refused = bma_exec::oauth::exchange(&plain, &exchange_body("attempt-0003")).await;
    assert_eq!(refused.unwrap_err().code, Code::HelperUnsupported);
}

#[test]
fn the_sealed_value_is_the_jcs_token_set_and_debug_prints_no_token() {
    use bma_broker::{BoundUrl, SecretBytes};
    let set = bma_exec::oauth::TokenSet {
        access_token: SecretBytes::new(ACCESS_1.into()),
        refresh_token: Some(SecretBytes::new(REFRESH_1.into())),
        token_type: "Bearer".into(),
        expires_at: Some(1_900_003_600),
        scope: None,
        token_endpoint: BoundUrl::parse(oauth_provider::TOKEN_URL).unwrap(),
        client_id: "client-1".into(),
        resource: BoundUrl::parse(oauth_provider::MCP_URL).unwrap(),
        client: None,
    };
    let sealed = set.sealed_value().unwrap();
    let expected = format!(
        r#"{{"access_token":"{ACCESS_1}","client_id":"client-1","expires_at":1900003600,"refresh_token":"{REFRESH_1}","scope":null,"token_endpoint":"https://auth.example.com/token","token_type":"Bearer"}}"#
    );
    assert_eq!(String::from_utf8(sealed.to_vec()).unwrap(), expected);
    let back = bma_exec::oauth::TokenSet::from_sealed_value(&sealed, set.resource.clone()).unwrap();
    assert_eq!(back.sealed_value().unwrap().to_vec(), sealed.to_vec());
    no_token_in(&format!("{set:?} {back:?}"));
    let wrong = br#"{"access_token":"a","extra":1}"#;
    let refused = bma_exec::oauth::TokenSet::from_sealed_value(wrong, set.resource.clone());
    assert_eq!(refused.unwrap_err().code, Code::SecretFormatUnsupported);
}
