//! Upstream OAuth custody on the managed vault, on two replicas: a token set sealed on one is
//! used and refreshed on the other, the app gets references only, and a forgotten set stays dead
//! while the same connection can be authorized again.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bma_keysvc::KeyService;
use bma_sidecar::testing::*;
use bma_vault::Injection;
use bma_vault::managed::ManagedAddress;
use serde_json::{Value, json};

const MCP_HOST: &str = "mcp.example.com";
const MCP_URL: &str = "https://mcp.example.com/mcp";
const AUTH_HOST: &str = "auth.example.com";
const TOKEN_URL: &str = "https://auth.example.com/token";
const PERSON: &str = "0192f0c0-4444-7000-8000-000000000004";
const RPC: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
const TOKENS: [&str; 4] = [
    "atok-quiver-marmot-0001",
    "rtok-lantern-otter-0001",
    "atok-ladder-heron-0002",
    "rtok-meadow-badger-0002",
];

/// A token endpoint with rotating refresh tokens: each refresh token is spent once.
fn provider(refreshes: Arc<AtomicUsize>) -> impl Fn(&Recorded) -> Vec<Vec<u8>> + Send + Sync {
    move |request: &Recorded| {
        let body = String::from_utf8_lossy(&request.body).into_owned();
        let granted = |access: &str, refresh: &str| {
            let answer = json!({
                "access_token": access, "token_type": "Bearer", "expires_in": 3600,
                "refresh_token": refresh,
            });
            reply(
                200,
                &[("content-type", "application/json")],
                answer.to_string().as_bytes(),
            )
        };
        if body.contains("grant_type=authorization_code") {
            return granted(TOKENS[0], TOKENS[1]);
        }
        let spent = refreshes.fetch_add(1, Ordering::SeqCst);
        if spent == 0 && body.contains(&format!("refresh_token={}", TOKENS[1])) {
            return granted(TOKENS[2], TOKENS[3]);
        }
        let error = json!({ "error": "invalid_grant" });
        reply(
            400,
            &[("content-type", "application/json")],
            error.to_string().as_bytes(),
        )
    }
}

fn echo(request: &Recorded) -> Vec<Vec<u8>> {
    let seen = request.header("authorization").unwrap_or("none").to_owned();
    reply(
        200,
        &[("content-type", "application/json")],
        seen.as_bytes(),
    )
}

struct Connector {
    at: ManagedAddress,
    envelope: Vec<u8>,
}

impl Connector {
    /// The connector's binding item: a managed secret bound to exactly the two hosts.
    async fn seal(two: &TwoReplicas) -> Self {
        let at = address(1, 30, 1);
        let mut entered = plain(b"oauth-binding", two.now());
        entered.binding.hosts = vec![AUTH_HOST.into(), MCP_HOST.into()];
        entered.inject = Injection::OauthAccessToken;
        let envelope = two.seal_active(&two.a, at, &entered).await.envelope;
        Self { at, envelope }
    }

    fn exchange(&self, attempt: &str) -> Value {
        json!({
            "v": 1, "org": self.at.org, "connection": CONNECTION, "attempt": attempt,
            "token_endpoint": TOKEN_URL, "resource": MCP_URL, "code": "code-otter-0001",
            "verifier": "verifier-0123456789-0123456789-0123456789-abc",
            "redirect_uri": "https://app.example.com/connectors/oauth/callback",
            "client_id": "https://app.example.com/oauth/client-metadata.json",
            "binding": {
                "reference": "bma://oauth-binding", "item": self.at.secret,
                "items": [managed_item(self.at, &self.envelope)],
            },
        })
    }

    fn by_ref(&self, secret_ref: &str) -> Value {
        json!({
            "v": 1, "org": self.at.org, "connection": CONNECTION, "secret_ref": secret_ref,
            "binding": {
                "reference": "bma://oauth-binding", "item": self.at.secret,
                "items": [managed_item(self.at, &self.envelope)],
            },
        })
    }

    /// An MCP call on the connection whose secret is the token set `secret_ref`.
    fn call(&self, two: &TwoReplicas, n: u64, secret_ref: &str) -> Value {
        let mut request = exec_request(n, two.now(), self.at.org, "POST", MCP_URL);
        request["actor"] = json!({
            "person": PERSON, "agent": null, "client": null, "run": null, "token_kind": "api"
        });
        request["connection"]["kind"] = json!("mcp_http");
        request["connection"]["secret"] =
            json!({ "reference": secret_ref, "item": self.at.secret });
        request["items"] = json!([managed_item(self.at, &self.envelope)]);
        request["request"]["headers"] = json!([["authorization", format!("Bearer {secret_ref}")]]);
        with_body(request, RPC)
    }
}

fn no_token_in(text: &str) {
    for token in TOKENS {
        assert!(!text.contains(token), "{token} in {text}");
    }
}

fn last_bearer(server: &Server) -> String {
    let requests = server.requests();
    requests
        .last()
        .unwrap()
        .header("authorization")
        .unwrap()
        .to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_set_sealed_on_one_replica_is_used_refreshed_and_forgotten_on_the_other() {
    let two = TwoReplicas::new();
    let refreshes = Arc::new(AtomicUsize::new(0));
    let _auth = two
        .upstream(AUTH_HOST, OTHER_IP, provider(refreshes.clone()))
        .await;
    let mcp = two.upstream(MCP_HOST, BOUND_IP, echo).await;
    let connector = Connector::seal(&two).await;

    let answer = two
        .a
        .outcome("/v1/oauth/exchange", &connector.exchange("attempt-0001"))
        .await;
    let answer = answer.unwrap();
    no_token_in(&answer.to_string());
    let secret_ref = answer["secret_ref"].as_str().unwrap().to_owned();
    assert!(secret_ref.starts_with("bma://oauth-"), "{secret_ref}");
    assert_eq!(answer["expires_at"], two.now() + 3600);
    // The same attempt again is not a second set.
    let twice = two
        .b
        .outcome("/v1/oauth/exchange", &connector.exchange("attempt-0001"))
        .await;
    assert_eq!(twice.unwrap_err(), "X_SECRET_VERSION_CONFLICT");

    let result = two.b.exec(&connector.call(&two, 1, &secret_ref)).await;
    assert_eq!(result["status"], "ok", "{result}");
    no_token_in(&result.to_string());
    assert_eq!(last_bearer(&mcp), format!("Bearer {}", TOKENS[0]));

    // Both replicas refresh at once: the rotating refresh token is spent once, and both
    // answer the set one of them wrote.
    let body = connector.by_ref(&secret_ref);
    let (on_a, on_b) = tokio::join!(
        two.a.outcome("/v1/oauth/refresh", &body),
        two.b.outcome("/v1/oauth/refresh", &body)
    );
    no_token_in(&format!("{on_a:?} {on_b:?}"));
    assert!(on_a.is_ok() || on_b.is_ok(), "{on_a:?} {on_b:?}");
    assert_eq!(
        refreshes.load(Ordering::SeqCst),
        1,
        "the refresh token was spent twice"
    );
    for (n, replica) in [(2, &two.a), (3, &two.b)] {
        let result = replica.exec(&connector.call(&two, n, &secret_ref)).await;
        assert_eq!(result["status"], "ok", "{}: {result}", replica.name);
        assert_eq!(last_bearer(&mcp), format!("Bearer {}", TOKENS[2]));
    }
    // One envelope and one key for the set, plus the binding item's key: no loser left behind.
    let keys = two.a.keys.as_ref();
    assert_eq!(KeyService::list(keys, "oauth/").unwrap().len(), 1);
    assert_eq!(KeyService::list(keys, "dk/").unwrap().len(), 2);

    let forgotten = two.a.outcome("/v1/oauth/forget", &body).await.unwrap();
    assert_eq!(forgotten["forgotten"], true, "{forgotten}");
    let sent = mcp.requests().len();
    let gone = two.b.exec(&connector.call(&two, 4, &secret_ref)).await;
    assert_eq!(gone["code"], "X_SECRET_NOT_FOUND", "{gone}");
    assert_eq!(mcp.requests().len(), sent);
    assert!(KeyService::list(keys, "oauth/").unwrap().is_empty());

    // Authorized again under the same name, on the replica that did not see the forget: a new
    // secret, and the old set stays dead.
    let again = two
        .b
        .outcome("/v1/oauth/exchange", &connector.exchange("attempt-0001"))
        .await;
    assert_eq!(again.unwrap()["secret_ref"], secret_ref.as_str());
    for (n, replica) in [(5, &two.a), (6, &two.b)] {
        let result = replica.exec(&connector.call(&two, n, &secret_ref)).await;
        assert_eq!(result["status"], "ok", "{}: {result}", replica.name);
        assert_eq!(last_bearer(&mcp), format!("Bearer {}", TOKENS[0]));
    }
    let destroyed = KeyService::list(keys, "active/").unwrap().len();
    assert_eq!(
        destroyed, 3,
        "the binding item, the forgotten set's tombstone, the new set"
    );
}
