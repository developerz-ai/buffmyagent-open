//! The connector's binding item, exactly (slice 11, step 4): a sealed binding that merely admits
//! the resource and token endpoint hosts is not enough, and every custodied call carries the item,
//! whose current tags reach the gate.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod mcp_support;
mod oauth_provider;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use bma_broker::Refusal;
use bma_canon::{SecretRole, SecretUse};
use bma_exec::{GateCheck, GateInput, GateOutcome};
use bma_types::Code;
use bma_vault::Injection;
use mcp_support::{item_id, run, seal, wire};
use oauth_provider::{
    AUTH_HOST, BINDING_ITEM, MCP_HOST, Provider, World, binding, binding_item, by_ref, call, echo,
    exchange_body,
};
use serde_json::{Value, json};

const EXACT: [&str; 2] = [MCP_HOST, AUTH_HOST];

fn exchange_with(attempt: &str, change: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut body: Value = serde_json::from_slice(&exchange_body(attempt)).unwrap();
    change(&mut body);
    serde_json::to_vec(&body).unwrap()
}

async fn exchanged(world: &World, change: impl FnOnce(&mut Value)) -> String {
    let body = exchange_with("attempt-0001", change);
    let answer = bma_exec::oauth::exchange(&world.exec, &body).await.unwrap();
    answer["secret_ref"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn a_binding_that_only_admits_the_hosts_is_refused() {
    let world = World::new(Provider::new(3600, true), echo()).await;
    let client_secret = |hosts: &[&str]| {
        let sealed = seal(
            item_id(20),
            b"csec-otter-0001",
            hosts,
            Injection::OauthAccessToken,
        );
        json!({ "reference": "bma://client-secret", "item": item_id(20).to_string(),
                "items": [wire(&sealed)] })
    };
    type Change = Box<dyn FnOnce(&mut Value)>;
    let cases: Vec<Change> = vec![
        // A wildcard that admits both hosts, and more.
        Box::new(|body| body["binding"] = binding(&["*.example.com"])),
        // Both hosts and one more.
        Box::new(|body| body["binding"] = binding(&[MCP_HOST, AUTH_HOST, "extra.example.com"])),
        // A client secret bound by a wildcard, or to the token endpoint and another host.
        Box::new(move |body| body["client_secret"] = client_secret(&["*.example.com"])),
        Box::new(move |body| body["client_secret"] = client_secret(&[AUTH_HOST, MCP_HOST])),
    ];
    for (n, change) in cases.into_iter().enumerate() {
        let body = exchange_with(&format!("attempt-000{n}"), change);
        let refused = bma_exec::oauth::exchange(&world.exec, &body).await;
        assert_eq!(
            refused.unwrap_err().code,
            Code::SecretBindingMismatch,
            "case {n}"
        );
    }
    // Exactly the two hosts, sealed to be sent as a bearer: an API key, not a connector's
    // binding item (review round 3, B2).
    let body = exchange_with("attempt-0009", |body| {
        let key = seal(
            item_id(BINDING_ITEM),
            b"api-key-0001",
            &EXACT,
            Injection::Bearer,
        );
        body["binding"]["items"] = json!([wire(&key)]);
    });
    let refused = bma_exec::oauth::exchange(&world.exec, &body).await;
    assert_eq!(refused.unwrap_err().code, Code::SecretFormatUnsupported);
    assert!(
        world.auth.requests().is_empty(),
        "the token endpoint was dialed"
    );
    // Exactly the two hosts, and a client secret bound to exactly the token endpoint, pass.
    exchanged(&world, |body| {
        body["client_secret"] = client_secret(&[AUTH_HOST]);
    })
    .await;
}

/// Records the tags each call's gate saw, and the secrets its canonical request names.
#[derive(Default)]
struct Tags(Mutex<Vec<Vec<String>>>, Mutex<Vec<Vec<SecretUse>>>);

impl GateCheck for Tags {
    fn check(&self, input: &GateInput<'_>) -> Result<GateOutcome, Refusal> {
        self.0.lock().unwrap().push(input.tags.to_vec());
        self.1.lock().unwrap().push(input.canonical.secrets.clone());
        Ok(GateOutcome::default())
    }
}

#[tokio::test]
async fn every_call_carries_the_binding_item_and_its_current_tags_reach_the_gate() {
    let gate = Arc::new(Tags::default());
    let world = World::with_gate(Provider::new(3600, true), echo(), gate.clone()).await;
    let reference = exchanged(&world, |_| {}).await;
    // A tag added since the exchange (version 2): the gate sees it.
    let mut request = call(&reference);
    request["items"] = json!([binding_item(2, &EXACT, &["prod", "production"])]);
    let result = run(&world.exec, &request).await;
    assert_eq!(result.code, None, "{result:?}");
    assert_eq!(
        gate.0.lock().unwrap().last().unwrap(),
        &["prod", "production"]
    );
    let sent = world.mcp.requests().len();
    // Refused, nothing sent: no binding item; another item; a newer version no longer exact.
    let other = seal(
        item_id(31),
        b"oauth-binding",
        &EXACT,
        Injection::OauthAccessToken,
    );
    let cases = [
        (json!([]), None, Code::SecretNotFound),
        (
            json!([wire(&other)]),
            Some(item_id(31)),
            Code::SecretVersionConflict,
        ),
        (
            json!([binding_item(
                3,
                &[MCP_HOST, AUTH_HOST, "extra.example.com"],
                &["prod"]
            )]),
            None,
            Code::SecretBindingMismatch,
        ),
    ];
    for (items, item, code) in cases {
        let mut request = call(&reference);
        request["items"] = items;
        if let Some(item) = item {
            request["connection"]["secret"]["item"] = json!(item.to_string());
        }
        let result = run(&world.exec, &request).await;
        assert_eq!(result.code, Some(code), "{result:?}");
    }
    assert_eq!(world.mcp.requests().len(), sent);
}

#[tokio::test]
async fn a_binding_item_older_than_the_exchange_is_a_version_conflict() {
    let world = World::new(Provider::new(3600, true), echo()).await;
    let reference = exchanged(&world, |body| {
        body["binding"]["items"] = json!([binding_item(2, &EXACT, &["prod"])]);
    })
    .await;
    // `call` carries version 1.
    let result = run(&world.exec, &call(&reference)).await;
    assert_eq!(result.code, Some(Code::SecretVersionConflict));
    assert!(world.mcp.requests().is_empty());
}

/// The canonical request names the binding item, its version and the set. Each refresh rotates
/// the tokens and stays the sign-in that was approved; another sign-in is another request.
#[tokio::test]
async fn a_call_names_its_sign_in_which_a_refresh_does_not_change() {
    let gate = Arc::new(Tags::default());
    let world = World::with_gate(Provider::new(3600, true), echo(), gate.clone()).await;
    let named = async |reference: &str, version: u64| {
        let mut request = call(reference);
        request["items"] = json!([binding_item(version, &EXACT, &["prod"])]);
        let result = run(&world.exec, &request).await;
        assert_eq!(result.code, None, "{result:?}");
        gate.1.lock().unwrap().last().unwrap().clone()
    };
    let of = |reference: &str, version: u64| {
        let token_set = reference.strip_prefix("bma://").unwrap().to_owned();
        let item = item_id(BINDING_ITEM).to_string();
        [SecretUse {
            token_set: Some(token_set),
            ..SecretUse::new(SecretRole::Connection, item, version)
        }]
    };
    let first = exchanged(&world, |_| {}).await;
    assert_eq!(named(&first, 1).await, of(&first, 1));
    let refresh = by_ref(&first, json!({}));
    bma_exec::oauth::refresh(&world.exec, &refresh)
        .await
        .unwrap();
    assert_eq!(world.provider.refreshes.load(Ordering::SeqCst), 1);
    assert_eq!(named(&first, 1).await, of(&first, 1), "after a refresh");
    assert_eq!(
        named(&first, 2).await,
        of(&first, 2),
        "the binding's version"
    );
    let again = exchange_with("attempt-0002", |_| {});
    let again = bma_exec::oauth::exchange(&world.exec, &again)
        .await
        .unwrap();
    let second = again["secret_ref"].as_str().unwrap();
    assert_ne!(second, first);
    assert_eq!(named(second, 1).await, of(second, 1));
}
