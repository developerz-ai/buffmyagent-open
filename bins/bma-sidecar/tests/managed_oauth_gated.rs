//! Upstream OAuth custody under signed gates (review round 4, findings 1 and 4): when the
//! connector's binding item carries signed gates, nothing of its token set is posted without a
//! proof. A refresh before a call waits for the call's gate, `/v1/oauth/refresh` is refused, and
//! a forget destroys the set here without a revocation upstream.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_sidecar::testing::*;
use bma_vault::Injection;
use bma_vault::managed::ManagedAddress;
use serde_json::{Value, json};

const MCP_HOST: &str = "mcp.example.com";
const MCP_URL: &str = "https://mcp.example.com/mcp";
const AUTH_HOST: &str = "auth.example.com";
const TOKEN_URL: &str = "https://auth.example.com/token";
const REVOKE_URL: &str = "https://auth.example.com/revoke";
const RPC: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
const FIRST: [&str; 2] = ["atok-quiver-marmot-0001", "rtok-lantern-otter-0001"];
const SECOND: [&str; 2] = ["atok-ladder-heron-0002", "rtok-meadow-badger-0002"];
const MISSING: (&str, &str) = ("X_HELPER_APPROVAL_REFUSED", "missing");

/// A token endpoint whose first access token expires in `expires_in` seconds.
fn provider(expires_in: u64) -> impl Fn(&Recorded) -> Vec<Vec<u8>> + Send + Sync {
    move |request: &Recorded| {
        if request.target == "/revoke" {
            return reply(200, &[], b"");
        }
        let body = String::from_utf8_lossy(&request.body).into_owned();
        let code = body.contains("grant_type=authorization_code");
        let (tokens, expires_in) = if code {
            (FIRST, expires_in)
        } else {
            (SECOND, 3600)
        };
        let answer = json!({
            "access_token": tokens[0], "token_type": "Bearer", "expires_in": expires_in,
            "refresh_token": tokens[1],
        });
        reply(
            200,
            &[("content-type", "application/json")],
            answer.to_string().as_bytes(),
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
    /// The connector's binding item, under `approver`'s signed gates when there is one.
    async fn seal(two: &TwoReplicas, approver: Option<&Approver>) -> Self {
        let at = address(1, 30, 1);
        let mut entered = plain(b"oauth-binding", two.now());
        entered.binding.hosts = vec![AUTH_HOST.into(), MCP_HOST.into()];
        entered.inject = Injection::OauthAccessToken;
        entered.signed_gates = approver.map(|approver| approver.gates(&["destroy_data"]));
        let envelope = two.seal_active(&two.a, at, &entered).await.envelope;
        Self { at, envelope }
    }

    /// Exchanges a code; the set records the provider's revocation endpoint.
    async fn exchange(&self, on: &Sidecar) -> String {
        let body = json!({
            "v": 1, "org": self.at.org, "connection": CONNECTION, "attempt": "attempt-0001",
            "token_endpoint": TOKEN_URL, "resource": MCP_URL, "code": "code-otter-0001",
            "verifier": "verifier-0123456789-0123456789-0123456789-abc",
            "redirect_uri": "https://app.example.com/connectors/oauth/callback",
            "client_id": "https://app.example.com/oauth/client-metadata.json",
            "revocation_endpoint": REVOKE_URL,
            "binding": {
                "reference": "bma://oauth-binding", "item": self.at.secret,
                "items": [managed_item(self.at, &self.envelope)],
            },
        });
        let answer = on.outcome("/v1/oauth/exchange", &body).await.unwrap();
        answer["secret_ref"].as_str().unwrap().to_owned()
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
        request["connection"]["kind"] = json!("mcp_http");
        request["connection"]["secret"] =
            json!({ "reference": secret_ref, "item": self.at.secret });
        request["items"] = json!([managed_item(self.at, &self.envelope)]);
        with_body(request, RPC)
    }
}

fn reason(result: &Value) -> (&str, &str) {
    (
        result["code"].as_str().unwrap_or_default(),
        result["cause"].as_str().unwrap_or_default(),
    )
}

/// The bearers the caller's own message reached the MCP server with.
fn bearers(server: &Server) -> Vec<String> {
    let sent = server.requests();
    let own = sent.iter().filter(|request| request.body == RPC);
    own.map(|request| request.header("authorization").unwrap().to_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_expiring_token_under_signed_gates_is_refreshed_only_after_the_gate() {
    let two = TwoReplicas::new();
    // Expires in 30 s: inside the 60 s skew, so every call wants a fresh token.
    let auth = two.upstream(AUTH_HOST, OTHER_IP, provider(30)).await;
    let mcp = two.upstream(MCP_HOST, BOUND_IP, echo).await;
    let approver = Approver::new(3);
    let connector = Connector::seal(&two, Some(&approver)).await;
    let secret_ref = connector.exchange(&two.a).await;
    assert_eq!(auth.requests().len(), 1);

    // No proof: refused, and the refresh token went nowhere.
    for (n, replica) in [(1, &two.a), (2, &two.b)] {
        let refused = replica.exec(&connector.call(&two, n, &secret_ref)).await;
        assert_eq!(reason(&refused), MISSING, "{}: {refused}", replica.name);
    }
    assert_eq!(auth.requests().len(), 1, "a refresh before the gate");
    // The route has no proof to check either.
    let refused = two
        .b
        .outcome("/v1/oauth/refresh", &connector.by_ref(&secret_ref))
        .await;
    assert_eq!(refused, Err(MISSING.0.to_owned()));
    assert_eq!(auth.requests().len(), 1, "a refresh by the route");
    assert!(mcp.requests().is_empty());

    // The listed key signs the call: refreshed after its gate, sent with the fresh token.
    let mut approved = connector.call(&two, 3, &secret_ref);
    approved["approval"] = request_proof(&approver, &approved);
    let result = two.b.exec(&approved).await;
    assert_eq!(result["status"], "ok", "{result}");
    assert_eq!(auth.requests().len(), 2);
    assert_eq!(bearers(&mcp), [format!("Bearer {}", SECOND[0])]);
    for token in FIRST.iter().chain(&SECOND) {
        assert!(!result.to_string().contains(token), "{token} in {result}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_forgotten_set_under_signed_gates_is_destroyed_without_a_revocation() {
    let two = TwoReplicas::new();
    let auth = two.upstream(AUTH_HOST, OTHER_IP, provider(3600)).await;
    let _mcp = two.upstream(MCP_HOST, BOUND_IP, echo).await;
    let approver = Approver::new(3);
    let connector = Connector::seal(&two, Some(&approver)).await;
    let secret_ref = connector.exchange(&two.a).await;

    let body = connector.by_ref(&secret_ref);
    let forgotten = two.b.outcome("/v1/oauth/forget", &body).await.unwrap();
    assert_eq!(forgotten["forgotten"], true, "{forgotten}");
    assert_eq!(forgotten["revoked"], false, "{forgotten}");
    assert_eq!(auth.requests().len(), 1, "only the exchange");
    let mut gone = connector.call(&two, 1, &secret_ref);
    gone["approval"] = request_proof(&approver, &gone);
    assert_eq!(two.a.exec(&gone).await["code"], "X_SECRET_NOT_FOUND");
}

/// The control: without signed gates the same set is revoked where its exchange recorded, on a
/// replica that only read the sealed set, and the route refreshes it.
#[tokio::test(flavor = "multi_thread")]
async fn without_signed_gates_the_set_is_refreshed_by_the_route_and_revoked_upstream() {
    let two = TwoReplicas::new();
    let auth = two.upstream(AUTH_HOST, OTHER_IP, provider(3600)).await;
    let _mcp = two.upstream(MCP_HOST, BOUND_IP, echo).await;
    let connector = Connector::seal(&two, None).await;
    let secret_ref = connector.exchange(&two.a).await;

    let body = connector.by_ref(&secret_ref);
    two.b.outcome("/v1/oauth/refresh", &body).await.unwrap();
    let forgotten = two.b.outcome("/v1/oauth/forget", &body).await.unwrap();
    assert_eq!(forgotten["revoked"], true, "{forgotten}");
    let sent = auth.requests();
    let revocation = sent.last().unwrap();
    assert_eq!(revocation.target, "/revoke");
    let form = String::from_utf8_lossy(&revocation.body).into_owned();
    assert!(form.contains(&format!("token={}", SECOND[1])), "{form}");
}
