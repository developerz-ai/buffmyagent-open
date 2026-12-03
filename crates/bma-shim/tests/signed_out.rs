//! Signed out (slice step 5): `initialize`, `ping` and `tools/list` are answered here, the first
//! tool call carries the instruction and ends the shim, and nothing reaches the hub. A keystore
//! that cannot be read answers the same way, saying why.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::Arc;

use bma_shim::token::Pending;
use bma_shim::{Credentials, Ended, Fixed, Forwarder, Token};
use bma_types::Code;
use serde_json::Value;
use support::FakeApp;
use support::io::run;

#[tokio::test]
async fn signed_out_initialize_is_answered_and_the_first_tool_call_ends_the_shim() {
    let fake = FakeApp::start().await;
    let forwarder = Arc::new(Forwarder::new(fake.app(), Arc::new(Fixed::new(None))));
    let (ended, lines) = run(
        &forwarder,
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
    )
    .await;
    assert_eq!(ended, Ended::Closed);
    let init: Value = serde_json::from_str(&lines[0]).unwrap();
    assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
    let (_, lines) = run(
        &forwarder,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
    )
    .await;
    let list: Value = serde_json::from_str(&lines[0]).unwrap();
    assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 6);
    let input = "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"docs\"}}\n\
                 {\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"docs\"}}\n";
    let (ended, lines) = run(&forwarder, input).await;
    assert_eq!(ended, Ended::SignedOut);
    let call: Value = serde_json::from_str(&lines[0]).unwrap();
    assert_eq!(
        call["result"]["content"][0]["text"],
        bma_shim::signed_out::SIGN_IN
    );
    assert!(fake.requests("/mcp").is_empty(), "nothing reached the hub");
}

#[tokio::test]
async fn a_refresh_that_fails_for_another_reason_answers_an_error_and_keeps_serving() {
    use bma_shim::keystore::entry_name;
    use bma_shim::{Keystore, MemoryKeystore, OAuth, SignIn};
    let fake = FakeApp::start().await;
    fake.state.lock().unwrap().refresh_error = Some("invalid_client");
    let keystore = Arc::new(MemoryKeystore::new());
    let record = r#"{"client_id":"c","access_token":"a-0","expires_at":0,"refresh_token":"r-0"}"#;
    keystore.set(&entry_name(&fake.origin), record).unwrap();
    let dir = support::browser::state_dir();
    let sign_in = SignIn::new(OAuth::new(fake.app()), keystore.clone(), &dir);
    let forwarder = Arc::new(Forwarder::new(fake.app(), Arc::new(sign_in)));
    let (ended, lines) = run(
        &forwarder,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"docs"}}"#,
    )
    .await;
    assert_eq!(ended, Ended::Closed, "the shim keeps serving");
    let call: Value = serde_json::from_str(&lines[0]).unwrap();
    assert_eq!(call["error"]["data"]["code"], "X_HELPER_SIGN_IN_FAILED");
    assert!(keystore.get(&entry_name(&fake.origin)).unwrap().is_some());
}

/// A keystore that is locked.
struct Locked;

impl Credentials for Locked {
    fn current(&self) -> Pending<'_> {
        Box::pin(async { Err(Code::HelperKeystoreUnavailable) })
    }
    fn refreshed<'a>(&'a self, _: &'a Token) -> Pending<'a> {
        Box::pin(async { Err(Code::HelperKeystoreUnavailable) })
    }
}

#[tokio::test]
async fn a_keystore_that_cannot_be_read_still_answers_initialize_and_says_why_on_a_call() {
    let fake = FakeApp::start().await;
    let forwarder = Arc::new(Forwarder::new(fake.app(), Arc::new(Locked)));
    let (_, lines) = run(
        &forwarder,
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
    )
    .await;
    let init: Value = serde_json::from_str(&lines[0]).unwrap();
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    let (_, lines) = run(
        &forwarder,
        r#"{"jsonrpc":"2.0","id":2,"method":"resources/list"}"#,
    )
    .await;
    let other: Value = serde_json::from_str(&lines[0]).unwrap();
    assert_eq!(
        other["error"]["data"]["code"],
        "X_HELPER_KEYSTORE_UNAVAILABLE"
    );
    let (ended, lines) = run(
        &forwarder,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"docs"}}"#,
    )
    .await;
    assert_eq!(ended, Ended::SignedOut);
    let call: Value = serde_json::from_str(&lines[0]).unwrap();
    let text = call["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        text.contains("X_HELPER_KEYSTORE_UNAVAILABLE") && text.contains("mcp login"),
        "{text}"
    );
    assert!(fake.requests("/mcp").is_empty());
}
