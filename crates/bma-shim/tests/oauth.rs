//! Sign-in: the loopback listener takes one callback and closes, a wrong `state` is refused, the
//! requested scope is the agent endpoint's only, and refresh tokens rotate once across shims.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine as _;
use bma_shim::keystore::entry_name;
use bma_shim::{Credentials, Keystore, Loopback, MemoryKeystore, OAuth, SignIn, login, logout};
use bma_types::Code;
use sha2::{Digest, Sha256};
use support::{FakeApp, decode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn state_dir() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!("bma-shim-oauth-{}-{n}", std::process::id()))
}

fn port_of(redirect: &str) -> u16 {
    let rest = redirect.strip_prefix("http://127.0.0.1:").unwrap();
    rest.split('/').next().unwrap().parse().unwrap()
}

/// What a browser does with the redirect: one GET, the answer read whole.
async fn browser_get(port: u16, query: &str) -> String {
    let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let request =
        format!("GET /callback?{query} HTTP/1.1\r\nhost: 127.0.0.1\r\nconnection: close\r\n\r\n");
    tcp.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    tcp.read_to_string(&mut answer).await.unwrap();
    answer
}

#[tokio::test]
async fn the_loopback_takes_one_callback_then_closes() {
    let loopback = Loopback::bind().await.unwrap();
    let port = port_of(&loopback.redirect_uri());
    let waiting = tokio::spawn(loopback.wait("the-state", Duration::from_secs(5)));
    let page = browser_get(port, "state=the-state&code=code%2Dabc").await;
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");
    assert_eq!(waiting.await.unwrap().unwrap().as_str(), "code-abc");
    assert!(
        TcpStream::connect(("127.0.0.1", port)).await.is_err(),
        "closed after one callback"
    );
}

#[tokio::test]
async fn a_wrong_state_or_an_error_is_refused_and_still_closes() {
    for query in [
        "state=not-it&code=c",
        "state=s&error=access_denied",
        "state=s",
    ] {
        let loopback = Loopback::bind().await.unwrap();
        let port = port_of(&loopback.redirect_uri());
        let waiting = tokio::spawn(loopback.wait("s", Duration::from_secs(5)));
        browser_get(port, query).await;
        assert_eq!(
            waiting.await.unwrap().unwrap_err(),
            Code::HelperSignInFailed,
            "{query}"
        );
        assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
    }
}

#[tokio::test]
async fn no_callback_in_the_window_is_refused() {
    let loopback = Loopback::bind().await.unwrap();
    let refused = loopback.wait("s", Duration::from_millis(50)).await;
    assert_eq!(refused.unwrap_err(), Code::HelperSignInFailed);
}

fn query_of(url: &str) -> HashMap<String, String> {
    let (_, query) = url.split_once('?').unwrap();
    query
        .split('&')
        .map(|pair| pair.split_once('=').unwrap())
        .map(|(k, v)| (decode(k), decode(v)))
        .collect()
}

/// Signs in through the fake, playing the browser. Returns the authorization URL's query.
async fn sign_in_through(
    fake: &FakeApp,
    sign_in: &SignIn,
) -> (Result<(), Code>, HashMap<String, String>) {
    fake.state
        .lock()
        .unwrap()
        .codes
        .insert("code-one".to_owned());
    let seen = Arc::new(std::sync::Mutex::new(HashMap::new()));
    let keep = seen.clone();
    let outcome = login(sign_in, move |url| {
        let query = query_of(url);
        *keep.lock().unwrap() = query.clone();
        let port = port_of(&query["redirect_uri"]);
        let state = query["state"].clone();
        tokio::spawn(
            async move { browser_get(port, &format!("state={state}&code=code-one")).await },
        );
    })
    .await;
    let query = seen.lock().unwrap().clone();
    (outcome, query)
}

#[tokio::test]
async fn login_asks_for_the_agent_scopes_only_with_pkce_and_stores_the_grant() {
    let fake = FakeApp::start().await;
    let keystore = Arc::new(MemoryKeystore::new());
    let sign_in = SignIn::new(OAuth::new(fake.app()), keystore.clone(), &state_dir());
    let (outcome, query) = sign_in_through(&fake, &sign_in).await;
    outcome.unwrap();
    assert_eq!(query["scope"], "hub:read hub:write");
    assert!(!query["scope"].contains("admin"));
    assert_eq!(query["response_type"], "code");
    assert_eq!(query["code_challenge_method"], "S256");
    assert_eq!(
        query["client_id"],
        format!("{}/oauth/cli-client-metadata.json", fake.origin)
    );
    assert_eq!(query["resource"], format!("{}/mcp", fake.origin));
    let exchange = &fake.requests("/oauth/token")[0];
    let form: HashMap<_, _> = String::from_utf8(exchange.body.clone())
        .unwrap()
        .split('&')
        .map(|p| p.split_once('=').unwrap())
        .map(|(k, v)| (decode(k), decode(v)))
        .collect();
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(form["code_verifier"].as_bytes()));
    assert_eq!(challenge, query["code_challenge"]);
    assert_eq!(form["redirect_uri"], query["redirect_uri"]);
    let stored = keystore.get(&entry_name(&fake.origin)).unwrap().unwrap();
    assert!(stored.contains("access-token-1") && stored.contains("refresh-token-1"));
    let token = sign_in.current().await.unwrap().unwrap();
    assert_eq!(token.reveal(), "access-token-1");
}

#[tokio::test]
async fn a_grant_with_any_other_scope_is_refused() {
    let fake = FakeApp::start().await;
    fake.state.lock().unwrap().granted_scope = "hub:read admin:connectors".to_owned();
    let keystore = Arc::new(MemoryKeystore::new());
    let sign_in = SignIn::new(OAuth::new(fake.app()), keystore.clone(), &state_dir());
    let (outcome, _) = sign_in_through(&fake, &sign_in).await;
    assert_eq!(outcome.unwrap_err(), Code::HelperSignInFailed);
    assert!(keystore.get(&entry_name(&fake.origin)).unwrap().is_none());
}

fn expired(fake: &FakeApp, keystore: &MemoryKeystore) {
    fake.state
        .lock()
        .unwrap()
        .refresh
        .insert("refresh-token-0".to_owned(), false);
    let record =
        r#"{"access_token":"access-token-0","expires_at":0,"refresh_token":"refresh-token-0"}"#;
    keystore.set(&entry_name(&fake.origin), record).unwrap();
}

#[tokio::test]
async fn two_shims_refreshing_at_once_spend_the_refresh_token_once() {
    let fake = FakeApp::start().await;
    let keystore = Arc::new(MemoryKeystore::new());
    expired(&fake, &keystore);
    let dir = state_dir();
    let one = SignIn::new(OAuth::new(fake.app()), keystore.clone(), &dir);
    let two = SignIn::new(OAuth::new(fake.app()), keystore.clone(), &dir);
    let (a, b) = tokio::join!(one.current(), two.current());
    let (a, b) = (a.unwrap().unwrap(), b.unwrap().unwrap());
    assert!(a.same_as(&b));
    let state = fake.state.lock().unwrap();
    assert_eq!(state.minted, 1);
    assert!(!state.replayed, "a spent refresh token never went back");
}

#[tokio::test]
async fn a_refused_refresh_signs_out() {
    let fake = FakeApp::start().await;
    let keystore = Arc::new(MemoryKeystore::new());
    expired(&fake, &keystore);
    fake.state.lock().unwrap().refresh.clear();
    let sign_in = SignIn::new(OAuth::new(fake.app()), keystore.clone(), &state_dir());
    assert!(sign_in.current().await.unwrap().is_none());
    assert!(keystore.get(&entry_name(&fake.origin)).unwrap().is_none());
}

#[tokio::test]
async fn a_401_with_a_token_another_shim_already_replaced_takes_that_one() {
    let fake = FakeApp::start().await;
    let keystore = Arc::new(MemoryKeystore::new());
    let sign_in = SignIn::new(OAuth::new(fake.app()), keystore.clone(), &state_dir());
    let (outcome, _) = sign_in_through(&fake, &sign_in).await;
    outcome.unwrap();
    let stale = bma_shim::Token::new("access-token-from-before".to_owned());
    let fresh = sign_in.refreshed(&stale).await.unwrap().unwrap();
    assert_eq!(fresh.reveal(), "access-token-1");
    assert_eq!(fake.state.lock().unwrap().minted, 1, "no refresh was spent");
    let renewed = sign_in.refreshed(&fresh).await.unwrap().unwrap();
    assert_eq!(renewed.reveal(), "access-token-2");
}

#[tokio::test]
async fn logout_revokes_the_refresh_token_and_removes_the_entry() {
    let fake = FakeApp::start().await;
    let keystore = Arc::new(MemoryKeystore::new());
    let sign_in = SignIn::new(OAuth::new(fake.app()), keystore.clone(), &state_dir());
    let (outcome, _) = sign_in_through(&fake, &sign_in).await;
    outcome.unwrap();
    logout(&sign_in).await.unwrap();
    let revoke = &fake.requests("/oauth/revoke")[0];
    assert!(String::from_utf8_lossy(&revoke.body).contains("token=refresh-token-1"));
    assert!(keystore.get(&entry_name(&fake.origin)).unwrap().is_none());
    logout(&sign_in).await.unwrap();
}
