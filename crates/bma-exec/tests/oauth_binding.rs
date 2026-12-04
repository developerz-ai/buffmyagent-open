//! The token set's sealed binding (slice 11, step 4): the exchange needs the connector's sealed
//! item to admit the resource and token endpoint hosts, a call needs the row to agree with them,
//! the item's tags and the row's expiry hold for custodied tokens, and a dead refresh token is
//! posted once.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod mcp_support;
mod oauth_provider;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use bma_broker::Refusal;
use bma_exec::oauth::{BindingItem, TokenSet};
use bma_exec::{GateCheck, GateInput, GateOutcome};
use bma_types::Code;
use mcp_support::{NOW, run};
use oauth_provider::{
    ACCESS_1, ATTACKER_HOST, AUTH_HOST, MCP_HOST, Provider, REFRESH_1, World, binding, by_ref,
    call, echo, exchange_body,
};
use serde_json::{Value, json};

fn exchange_with(change: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut body: Value = serde_json::from_slice(&exchange_body("attempt-0001")).unwrap();
    change(&mut body);
    serde_json::to_vec(&body).unwrap()
}

fn secret_ref(answer: &Value) -> String {
    answer["secret_ref"].as_str().unwrap().to_owned()
}

fn nothing_sent(world: &World) {
    assert!(
        world.auth.requests().is_empty(),
        "the token endpoint was dialed"
    );
    assert_eq!(world.attacker.connections(), 0);
}

#[tokio::test]
async fn an_exchange_outside_the_sealed_binding_never_reaches_the_token_endpoint() {
    let world = World::new(Provider::new(3600, true), echo()).await;
    let cases: [fn(&mut Value); 4] = [
        // A resource the connector's sealed item does not name.
        |body| body["resource"] = json!("https://attacker.example.com/mcp"),
        // A token endpoint it does not name.
        |body| body["token_endpoint"] = json!("https://attacker.example.com/token"),
        // A binding item that names only the resource.
        |body| body["binding"] = binding(&[MCP_HOST]),
        |body| body["binding"] = binding(&[AUTH_HOST]),
    ];
    for change in cases {
        let refused = bma_exec::oauth::exchange(&world.exec, &exchange_with(change)).await;
        assert_eq!(refused.unwrap_err().code, Code::SecretBindingMismatch);
    }
    // A revoked binding item, and none at all.
    let revoked = exchange_with(|body| body["binding"]["revoked"] = json!(true));
    let refused = bma_exec::oauth::exchange(&world.exec, &revoked).await;
    assert_eq!(refused.unwrap_err().code, Code::SecretRevoked);
    let missing = exchange_with(|body| {
        body.as_object_mut().unwrap().remove("binding");
    });
    let refused = bma_exec::oauth::exchange(&world.exec, &missing).await;
    assert_eq!(refused.unwrap_err().code, Code::BrokerRequestInvalid);
    nothing_sent(&world);
}

#[tokio::test]
async fn a_call_whose_row_or_url_leaves_the_sealed_resource_sends_nothing() {
    let world = World::new(Provider::new(3600, true), echo()).await;
    let reference = secret_ref(&world.exchange().await);
    let sent = world.auth.requests().len();
    for row in [vec![ATTACKER_HOST], vec![MCP_HOST, ATTACKER_HOST], vec![]] {
        let mut request = call(&reference);
        request["connection"]["hosts"] = json!(row);
        let result = run(&world.exec, &request).await;
        assert_eq!(result.code, Some(Code::SecretBindingMismatch), "{row:?}");
    }
    // The row agrees but the URL is elsewhere: the access token's binding is the resource alone.
    let mut request = call(&reference);
    request["request"]["url"] = json!("https://attacker.example.com/mcp");
    let result = run(&world.exec, &request).await;
    assert_eq!(result.code, Some(Code::HostNotBound), "{result:?}");
    assert!(world.mcp.requests().is_empty());
    assert_eq!(world.auth.requests().len(), sent);
    assert_eq!(world.attacker.connections(), 0);
}

/// Records the tags each call's gate saw.
#[derive(Default)]
struct Tags(Mutex<Vec<Vec<String>>>);

impl GateCheck for Tags {
    fn check(&self, input: &GateInput<'_>) -> Result<GateOutcome, Refusal> {
        self.0.lock().unwrap().push(input.tags.to_vec());
        Ok(GateOutcome::default())
    }
}

#[tokio::test]
async fn custodied_tokens_carry_the_sealed_tags_and_honour_the_rows_expiry() {
    let gate = Arc::new(Tags::default());
    let world = World::with_gate(Provider::new(3600, true), echo(), gate.clone()).await;
    let reference = secret_ref(&world.exchange().await);
    let result = run(&world.exec, &call(&reference)).await;
    assert_eq!(result.code, None, "{result:?}");
    assert_eq!(*gate.0.lock().unwrap(), [vec![String::from("prod")]]);
    // Within the 60 s skew of the row's expiry: expired, nothing sent.
    let mut request = call(&reference);
    request["connection"]["secret"]["expires_at"] = json!(NOW + 30);
    let result = run(&world.exec, &request).await;
    assert_eq!(result.code, Some(Code::SecretExpired));
    assert_eq!(world.mcp.requests().len(), 1);
}

#[tokio::test]
async fn a_dead_refresh_token_is_posted_once() {
    // Expires in 30 s: every call wants a refresh.
    let world = World::new(Provider::new(30, true), echo()).await;
    let reference = secret_ref(&world.exchange().await);
    *world.provider.valid.lock().unwrap() = None;
    for _ in 0..3 {
        let result = run(&world.exec, &call(&reference)).await;
        assert_eq!(result.code, Some(Code::SecretRevoked), "{result:?}");
    }
    let refused = bma_exec::oauth::refresh(&world.exec, &by_ref(&reference, json!({})))
        .await
        .unwrap_err();
    assert_eq!(refused.code, Code::SecretRevoked);
    assert_eq!(world.provider.refreshes.load(Ordering::SeqCst), 1);
    assert!(world.mcp.requests().is_empty());
    // Forget still destroys it, and tells the provider where the exchange recorded.
    let forgotten = bma_exec::oauth::forget(&world.exec, &by_ref(&reference, json!({})))
        .await
        .unwrap();
    assert_eq!(
        forgotten,
        json!({ "forgotten": true, "revoked": true, "proxy_fallback": false })
    );
}

#[test]
fn the_sealed_value_is_the_jcs_token_set_and_debug_prints_no_token() {
    use bma_broker::{BoundUrl, SecretBytes};
    let set = TokenSet {
        access_token: SecretBytes::new(ACCESS_1.into()),
        refresh_token: Some(SecretBytes::new(REFRESH_1.into())),
        token_type: "Bearer".into(),
        expires_at: Some(1_900_003_600),
        scope: None,
        token_endpoint: BoundUrl::parse(oauth_provider::TOKEN_URL).unwrap(),
        client_id: "client-1".into(),
        resource: BoundUrl::parse(oauth_provider::MCP_URL).unwrap(),
        client: None,
        binding: BindingItem {
            item: mcp_support::item_id(30),
            version: 1,
        },
        revoked: false,
        revocation_endpoint: None,
    };
    let sealed = set.sealed_value().unwrap();
    let expected = format!(
        r#"{{"access_token":"{ACCESS_1}","client_id":"client-1","expires_at":1900003600,"refresh_token":"{REFRESH_1}","scope":null,"token_endpoint":"https://auth.example.com/token","token_type":"Bearer"}}"#
    );
    assert_eq!(String::from_utf8(sealed.to_vec()).unwrap(), expected);
    let back = TokenSet::from_sealed_value(&sealed, set.resource.clone(), set.binding).unwrap();
    assert_eq!(back.sealed_value().unwrap().to_vec(), sealed.to_vec());
    let shown = format!("{set:?} {back:?}");
    assert!(!shown.contains(ACCESS_1) && !shown.contains(REFRESH_1));
    assert_eq!(back.binding, set.binding);
    // A revoked set says so, in its JCS place, and reads back revoked.
    let revoked = set.revoked_copy().sealed_value().unwrap();
    let text = String::from_utf8(revoked.to_vec()).unwrap();
    assert!(text.contains(&format!(
        r#""refresh_token":"{REFRESH_1}","revoked":true,"scope""#
    )));
    let back = TokenSet::from_sealed_value(&revoked, set.resource.clone(), set.binding).unwrap();
    assert!(back.revoked);
    // A recorded revocation endpoint is in its JCS place and reads back; `expected` above, the
    // form of every set sealed before the field, reads back without one.
    assert!(back.revocation_endpoint.is_none());
    let recorded = TokenSet {
        revocation_endpoint: Some(BoundUrl::parse(oauth_provider::REVOKE_URL).unwrap()),
        ..set.revoked_copy()
    };
    let text = String::from_utf8(recorded.sealed_value().unwrap().to_vec()).unwrap();
    assert!(text.contains(
        r#"","revocation_endpoint":"https://auth.example.com/revoke","revoked":true,"scope""#
    ));
    let back = TokenSet::from_sealed_value(text.as_bytes(), set.resource.clone(), set.binding);
    assert_eq!(
        back.unwrap().revocation_endpoint.unwrap().as_str(),
        oauth_provider::REVOKE_URL
    );
    let wrong = br#"{"access_token":"a","extra":1}"#;
    let refused = TokenSet::from_sealed_value(wrong, set.resource.clone(), set.binding);
    assert_eq!(refused.unwrap_err().code, Code::SecretFormatUnsupported);
}
