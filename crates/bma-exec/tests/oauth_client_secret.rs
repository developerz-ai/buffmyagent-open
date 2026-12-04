//! A confidential client's secret (slice 11, step 9): a sealed reference resolved on the
//! executor, sent only to the token endpoint's host (Basic or form), kept for refresh and
//! revocation, and never in any answer.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod mcp_support;
mod oauth_provider;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bma_types::Code;
use bma_vault::Injection;
use mcp_support::{item_id, leaks, run, seal, wire};
use oauth_provider::{AUTH_HOST, Provider, REVOKE_URL, World, by_ref, call, echo, exchange_body};
use serde_json::{Value, json};

const CLIENT_SECRET: &str = "csec-otter-lantern-0001";
const ROTATED: &str = "csec-heron-meadow-0002";

/// A client secret on item `n`, sealed with `value` and bound to `host`: an item of the OAuth
/// kind, which no other route sends.
fn client_secret(n: u8, value: &str, host: &str, extra: Value) -> Value {
    sealed_as(n, value, host, Injection::OauthAccessToken, extra)
}

/// [`client_secret`] sealed with another injection.
fn sealed_as(n: u8, value: &str, host: &str, inject: Injection, extra: Value) -> Value {
    let sealed = seal(item_id(n), value.as_bytes(), &[host], inject);
    let mut spec = json!({
        "reference": "bma://client-secret",
        "item": item_id(n).to_string(),
        "items": [wire(&sealed)],
    });
    for (key, value) in extra.as_object().unwrap() {
        spec[key] = value.clone();
    }
    spec
}

fn exchange_with(attempt: &str, spec: Value) -> Vec<u8> {
    let mut body: Value = serde_json::from_slice(&exchange_body(attempt)).unwrap();
    body["client_secret"] = spec;
    serde_json::to_vec(&body).unwrap()
}

/// `authorization: Basic` of the form-encoded client id and `secret`.
fn basic(secret: &str) -> String {
    let id = "https%3A%2F%2Fapp.example.com%2Foauth%2Fclient-metadata.json";
    format!("Basic {}", STANDARD.encode(format!("{id}:{secret}")))
}

fn nowhere_but_the_token_endpoint(world: &World, secret: &str, answers: &[String]) {
    for answer in answers {
        assert!(
            !leaks(answer, secret, 6),
            "a piece of the client secret in {answer}"
        );
    }
    let mcp = format!("{:?}", world.mcp.requests());
    assert!(!leaks(&mcp, secret, 6) && !mcp.contains("Basic"), "{mcp}");
    assert_eq!(world.attacker.connections(), 0);
}

#[tokio::test]
async fn basic_by_default_kept_for_refresh_and_revocation_and_never_answered() {
    let world = World::new(Provider::new(3600, true), echo()).await;
    let spec = client_secret(20, CLIENT_SECRET, AUTH_HOST, json!({}));
    let body = exchange_with("attempt-0001", spec);
    let answer = bma_exec::oauth::exchange(&world.exec, &body).await.unwrap();
    let reference = answer["secret_ref"].as_str().unwrap().to_owned();
    let grant = world.auth.requests()[0].clone();
    assert_eq!(
        grant.header("authorization"),
        Some(basic(CLIENT_SECRET).as_str())
    );
    assert!(!String::from_utf8_lossy(&grant.body).contains("client_secret"));
    let result = run(&world.exec, &call(&reference)).await;
    assert_eq!(result.code, None, "{result:?}");
    // Refresh and revocation authenticate with the sealed secret; a rotated one replaces it.
    let refreshed = bma_exec::oauth::refresh(&world.exec, &by_ref(&reference, json!({})))
        .await
        .unwrap();
    let rotated = client_secret(21, ROTATED, AUTH_HOST, json!({}));
    let body = by_ref(&reference, json!({ "client_secret": rotated }));
    let again = bma_exec::oauth::refresh(&world.exec, &body).await.unwrap();
    let forget = by_ref(&reference, json!({ "revocation_endpoint": REVOKE_URL }));
    let forgotten = bma_exec::oauth::forget(&world.exec, &forget).await.unwrap();
    assert_eq!(
        forgotten,
        json!({ "forgotten": true, "revoked": true, "proxy_fallback": false })
    );
    let sent: Vec<_> = world
        .auth
        .requests()
        .iter()
        .skip(1)
        .map(|r| r.header("authorization").map(str::to_owned))
        .collect();
    assert_eq!(
        sent,
        [
            Some(basic(CLIENT_SECRET)),
            Some(basic(ROTATED)),
            Some(basic(ROTATED))
        ]
    );
    let answers = [answer, refreshed, again, forgotten].map(|a| a.to_string());
    let result = serde_json::to_string(&result).unwrap();
    for secret in [CLIENT_SECRET, ROTATED] {
        nowhere_but_the_token_endpoint(&world, secret, &answers);
        assert!(!leaks(&result, secret, 6));
    }
}

#[tokio::test]
async fn client_secret_post_goes_in_the_form_body_only() {
    let world = World::new(Provider::new(3600, true), echo()).await;
    let spec = client_secret(
        20,
        CLIENT_SECRET,
        AUTH_HOST,
        json!({ "method": "client_secret_post" }),
    );
    let answer = bma_exec::oauth::exchange(&world.exec, &exchange_with("attempt-0001", spec))
        .await
        .unwrap();
    let grant = world.auth.requests()[0].clone();
    assert_eq!(grant.header("authorization"), None);
    let form = String::from_utf8(grant.body).unwrap();
    assert!(
        form.contains(&format!("client_secret={CLIENT_SECRET}")),
        "{form}"
    );
    nowhere_but_the_token_endpoint(&world, CLIENT_SECRET, &[answer.to_string()]);
}

#[tokio::test]
async fn a_client_secret_not_bound_to_the_token_endpoint_or_revoked_is_never_sent() {
    let world = World::new(Provider::new(3600, true), echo()).await;
    let cases = [
        // Bound to the resource server, not the token endpoint.
        (
            client_secret(20, CLIENT_SECRET, "mcp.example.com", json!({})),
            Code::SecretBindingMismatch,
        ),
        (
            client_secret(20, CLIENT_SECRET, AUTH_HOST, json!({ "revoked": true })),
            Code::SecretRevoked,
        ),
        // An API key sealed to be sent as a bearer: the person did not seal it for a token
        // endpoint, which would get it as HTTP Basic or a form field on a path the app picks
        // (review round 3, B2).
        (
            sealed_as(20, CLIENT_SECRET, AUTH_HOST, Injection::Bearer, json!({})),
            Code::SecretFormatUnsupported,
        ),
        (
            sealed_as(
                20,
                CLIENT_SECRET,
                AUTH_HOST,
                Injection::Bearer,
                json!({ "method": "client_secret_post" }),
            ),
            Code::SecretFormatUnsupported,
        ),
        // A version the item was not sealed at: the signature and the cipher bind it.
        (
            {
                let mut spec = client_secret(20, CLIENT_SECRET, AUTH_HOST, json!({}));
                spec["items"][0]["version"] = json!(2);
                spec
            },
            Code::SecretDecryptFailed,
        ),
    ];
    for (n, (spec, code)) in cases.into_iter().enumerate() {
        let body = exchange_with(&format!("attempt-000{n}"), spec);
        let refused = bma_exec::oauth::exchange(&world.exec, &body)
            .await
            .unwrap_err();
        assert_eq!(refused.code, code);
        assert!(!leaks(&format!("{refused:?}"), CLIENT_SECRET, 6));
    }
    assert!(
        world.auth.requests().is_empty(),
        "the token endpoint was dialed"
    );
}
