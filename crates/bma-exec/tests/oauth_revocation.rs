//! Review round 4 (1): where a forgotten set is revoked. The revocation endpoint is recorded
//! with the set by the exchange that made it, and a `forget` names none: the tokens are never
//! posted to a path the app picks when it forgets.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod mcp_support;
mod oauth_provider;

use std::sync::atomic::Ordering;

use bma_types::Code;
use oauth_provider::{Provider, REFRESH_1, World, by_ref, echo, exchange_with};
use serde_json::{Value, json};

async fn exchanged(world: &World, extra: Value) -> String {
    let body = exchange_with("attempt-0001", extra);
    let answer = bma_exec::oauth::exchange(&world.exec, &body).await.unwrap();
    answer["secret_ref"].as_str().unwrap().to_owned()
}

fn destroyed_only() -> Value {
    json!({ "forgotten": true, "revoked": false, "proxy_fallback": false })
}

/// The attack of the finding: a method of the provider's API on the token endpoint's host that
/// reads `token` from a form body.
#[tokio::test]
async fn a_forget_that_names_an_endpoint_is_refused_and_nothing_is_posted() {
    let world = World::new(Provider::new(3600, true), echo()).await;
    let recorded = json!({ "revocation_endpoint": oauth_provider::REVOKE_URL });
    let reference = exchanged(&world, recorded).await;
    for endpoint in [
        "https://auth.example.com/api/chat.delete?channel=C1",
        oauth_provider::REVOKE_URL,
    ] {
        let forget = by_ref(&reference, json!({ "revocation_endpoint": endpoint }));
        let refused = bma_exec::oauth::forget(&world.exec, &forget).await;
        assert_eq!(
            refused.unwrap_err().code,
            Code::BrokerRequestInvalid,
            "{endpoint}"
        );
    }
    let sent = world.auth.requests();
    assert_eq!(sent.len(), 1, "only the exchange: {sent:?}");
    assert!(!format!("{sent:?}").contains(REFRESH_1));
    // The set is still there, and is revoked where the exchange said.
    let forgotten = bma_exec::oauth::forget(&world.exec, &by_ref(&reference, json!({}))).await;
    assert_eq!(
        forgotten.unwrap(),
        json!({ "forgotten": true, "revoked": true, "proxy_fallback": false })
    );
    assert_eq!(world.auth.requests().last().unwrap().target, "/revoke");
    assert_eq!(world.provider.revocations.load(Ordering::SeqCst), 1);
}

/// The revocation posts a token, so the forget must show the set's binding item: without it,
/// or with an item that is not the set's, the set is destroyed and nothing is posted.
#[tokio::test]
async fn a_forget_without_the_sets_binding_item_posts_nothing() {
    let other = oauth_provider::binding_item(1, &["mcp.example.com", "auth.example.com"], &[]);
    let mut other_item = other.clone();
    other_item["item_id"] = json!(mcp_support::item_id(31).to_string());
    for binding in [
        Value::Null,
        json!({
            "reference": "bma://oauth-binding", "item": mcp_support::item_id(31).to_string(),
            "items": [other_item],
        }),
    ] {
        let world = World::new(Provider::new(3600, true), echo()).await;
        let recorded = json!({ "revocation_endpoint": oauth_provider::REVOKE_URL });
        let reference = exchanged(&world, recorded).await;
        let forget = by_ref(&reference, json!({ "binding": binding }));
        let answer = bma_exec::oauth::forget(&world.exec, &forget).await.unwrap();
        assert_eq!(answer, destroyed_only(), "{binding}");
        assert_eq!(world.auth.requests().len(), 1, "{binding}");
    }
}

/// Off the token endpoint's host and port, or not a URL at all: not recorded, so never dialed.
/// The sign-in itself goes on.
#[tokio::test]
async fn an_endpoint_off_the_token_host_is_not_recorded_and_the_set_is_only_destroyed() {
    for endpoint in [
        "https://attacker.example.com/revoke",
        "https://auth.example.com:8443/revoke",
        "not a url",
    ] {
        let world = World::new(Provider::new(3600, true), echo()).await;
        let reference = exchanged(&world, json!({ "revocation_endpoint": endpoint })).await;
        let forget = by_ref(&reference, json!({}));
        let answer = bma_exec::oauth::forget(&world.exec, &forget).await.unwrap();
        assert_eq!(answer, destroyed_only(), "{endpoint}");
        assert_eq!(world.attacker.connections(), 0, "{endpoint}: never dialed");
        assert_eq!(world.auth.requests().len(), 1, "{endpoint}: no revocation");
        let refreshed = bma_exec::oauth::refresh(&world.exec, &forget).await;
        assert_eq!(
            refreshed.err().map(|refusal| refusal.code),
            Some(Code::SecretNotFound),
            "{endpoint}"
        );
    }
}

/// An exchange that named none, as every set sealed before this field: destroyed here, not
/// revoked upstream.
#[tokio::test]
async fn a_set_without_a_recorded_endpoint_is_destroyed_without_a_revocation() {
    let world = World::new(Provider::new(3600, true), echo()).await;
    let reference = exchanged(&world, json!({})).await;
    let forget = by_ref(&reference, json!({}));
    let answer = bma_exec::oauth::forget(&world.exec, &forget).await.unwrap();
    assert_eq!(answer, destroyed_only());
    assert_eq!(world.auth.requests().len(), 1);
}
