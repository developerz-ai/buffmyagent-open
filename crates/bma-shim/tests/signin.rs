//! Sign-in edges: which client id a sign-in uses, which refusals sign the person out, and what
//! logout and a second login do to the grant on the hub.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::Arc;

use bma_shim::keystore::entry_name;
use bma_shim::{Credentials, Keystore, MemoryKeystore, OAuth, SignIn, SignedOut, logout};
use bma_types::Code;
use support::FakeApp;
use support::browser::{sign_in_through, state_dir};

fn signed_in_store(fake: &FakeApp) -> (Arc<MemoryKeystore>, SignIn) {
    let keystore = Arc::new(MemoryKeystore::new());
    let sign_in = SignIn::new(OAuth::new(fake.app()), keystore.clone(), &state_dir());
    (keystore, sign_in)
}

#[tokio::test]
async fn a_server_without_metadata_documents_gets_a_registered_client_kept_for_refresh() {
    let fake = FakeApp::start().await;
    {
        let mut state = fake.state.lock().unwrap();
        state.no_documents = true;
        state.registration = true;
    }
    let (keystore, sign_in) = signed_in_store(&fake);
    let (outcome, query) = sign_in_through(&fake, &sign_in).await;
    outcome.unwrap();
    assert_eq!(query["client_id"], "registered-client-1");
    let registered = &fake.requests("/oauth/register")[0];
    let asked: serde_json::Value = serde_json::from_slice(&registered.body).unwrap();
    assert_eq!(asked["redirect_uris"][0], query["redirect_uri"]);
    assert_eq!(asked["token_endpoint_auth_method"], "none");
    let stored = keystore.get(&entry_name(&fake.origin)).unwrap().unwrap();
    assert!(stored.contains("registered-client-1"));
    let stale = bma_shim::Token::new("access-token-1".to_owned());
    sign_in.refreshed(&stale).await.unwrap().unwrap();
    let refresh = String::from_utf8(fake.requests("/oauth/token")[1].body.clone()).unwrap();
    assert!(
        refresh.contains("client_id=registered-client-1"),
        "{refresh}"
    );
}

#[tokio::test]
async fn a_server_with_neither_way_in_refuses_the_sign_in() {
    let fake = FakeApp::start().await;
    fake.state.lock().unwrap().no_documents = true;
    let (_, sign_in) = signed_in_store(&fake);
    let (outcome, query) = sign_in_through(&fake, &sign_in).await;
    assert_eq!(outcome.unwrap_err(), Code::HelperSignInFailed);
    assert!(query.is_empty(), "no browser was opened");
}

#[tokio::test]
async fn only_invalid_grant_signs_out_and_any_other_refusal_keeps_the_sign_in() {
    let fake = FakeApp::start().await;
    let (keystore, sign_in) = signed_in_store(&fake);
    let (outcome, _) = sign_in_through(&fake, &sign_in).await;
    outcome.unwrap();
    let stale = bma_shim::Token::new("access-token-1".to_owned());
    for error in [
        "invalid_client",
        "invalid_request",
        "invalid_scope",
        "server_error",
    ] {
        fake.state.lock().unwrap().refresh_error = Some(error);
        assert_eq!(
            sign_in.refreshed(&stale).await.unwrap_err(),
            Code::HelperSignInFailed,
            "{error}"
        );
        assert!(
            keystore.get(&entry_name(&fake.origin)).unwrap().is_some(),
            "{error} kept it"
        );
    }
    fake.state.lock().unwrap().refresh_error = Some("invalid_grant");
    assert!(sign_in.refreshed(&stale).await.unwrap().is_none());
    assert!(keystore.get(&entry_name(&fake.origin)).unwrap().is_none());
}

#[tokio::test]
async fn logout_says_when_the_hub_did_not_confirm_the_revocation() {
    let fake = FakeApp::start().await;
    let (keystore, sign_in) = signed_in_store(&fake);
    sign_in_through(&fake, &sign_in).await.0.unwrap();
    fake.state.lock().unwrap().revoke_status = 503;
    assert_eq!(logout(&sign_in).await.unwrap(), SignedOut::RemovedHereOnly);
    assert!(keystore.get(&entry_name(&fake.origin)).unwrap().is_none());
    assert_eq!(logout(&sign_in).await.unwrap(), SignedOut::WasNot);
    sign_in_through(&fake, &sign_in).await.0.unwrap();
    fake.state.lock().unwrap().revoke_status = 0;
    assert_eq!(logout(&sign_in).await.unwrap(), SignedOut::Revoked);
}

#[tokio::test]
async fn with_no_revocation_endpoint_logout_says_the_grant_may_still_be_live() {
    let fake = FakeApp::start().await;
    fake.state.lock().unwrap().no_revocation = true;
    let (_, sign_in) = signed_in_store(&fake);
    sign_in_through(&fake, &sign_in).await.0.unwrap();
    assert_eq!(logout(&sign_in).await.unwrap(), SignedOut::RemovedHereOnly);
}

#[tokio::test]
async fn a_second_login_revokes_the_grant_it_replaces() {
    let fake = FakeApp::start().await;
    let (keystore, sign_in) = signed_in_store(&fake);
    sign_in_through(&fake, &sign_in).await.0.unwrap();
    sign_in_through(&fake, &sign_in).await.0.unwrap();
    let revoked = &fake.requests("/oauth/revoke")[0];
    assert!(String::from_utf8_lossy(&revoked.body).contains("token=refresh-token-1"));
    let stored = keystore.get(&entry_name(&fake.origin)).unwrap().unwrap();
    assert!(stored.contains("refresh-token-2"));
}
